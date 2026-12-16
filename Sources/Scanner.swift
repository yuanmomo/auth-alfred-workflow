import AVFoundation
import AppKit
import Vision

final class Scanner: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate, NSWindowDelegate {
  let session = AVCaptureSession()
  let queue = DispatchQueue(label: "local.auth.frames")
  let status = NSTextField(labelWithString: "Show the Android export QR code to the camera.")
  let panel = NSPanel(
    contentRect: NSRect(x: 0, y: 0, width: 620, height: 460), styleMask: [.titled, .closable],
    backing: .buffered, defer: false)
  var batch = Batch()
  var lastFrame = 0.0

  func run() throws -> Batch? {
    if AVCaptureDevice.authorizationStatus(for: .video) == .notDetermined {
      let ready = DispatchSemaphore(value: 0)
      AVCaptureDevice.requestAccess(for: .video) { _ in ready.signal() }
      while ready.wait(timeout: .now()) != .success {
        RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.1))
      }
    }
    guard AVCaptureDevice.authorizationStatus(for: .video) == .authorized else {
      throw Failure("Allow Auth Scanner in System Settings → Privacy & Security → Camera.")
    }
    let cameras = AVCaptureDevice.DiscoverySession(
      deviceTypes: [.continuityCamera, .external, .builtInWideAngleCamera], mediaType: .video,
      position: .unspecified
    ).devices
    guard let device = cameras.first(where: { $0.deviceType == .continuityCamera }) ?? cameras.first
    else {
      throw Failure(
        "No camera found. Lock the iPhone, place it in landscape near the Mac, or connect it by USB. Then run auth c sync again."
      )
    }
    let input = try AVCaptureDeviceInput(device: device)
    let output = AVCaptureVideoDataOutput()
    output.alwaysDiscardsLateVideoFrames = true
    output.setSampleBufferDelegate(self, queue: queue)
    guard session.canAddInput(input) else { throw Failure("Camera unavailable.") }
    session.addInput(input)
    guard session.canAddOutput(output) else { throw Failure("Cannot read camera frames.") }
    session.addOutput(output)
    panel.title = "Authenticator Sync — " + device.localizedName
    panel.delegate = self
    let view = NSView(frame: NSRect(x: 0, y: 50, width: 620, height: 410))
    view.wantsLayer = true
    let preview = AVCaptureVideoPreviewLayer(session: session)
    preview.frame = view.bounds
    view.layer?.addSublayer(preview)
    panel.contentView?.addSubview(view)
    status.frame = NSRect(x: 12, y: 14, width: 500, height: 24)
    panel.contentView?.addSubview(status)
    let cancel = NSButton(title: "Cancel", target: self, action: #selector(stop))
    cancel.frame = NSRect(x: 520, y: 10, width: 90, height: 30)
    cancel.keyEquivalent = "\u{1b}"
    panel.contentView?.addSubview(cancel)
    panel.center()
    queue.async { self.session.startRunning() }
    NSApp.runModal(for: panel)
    panel.orderOut(nil)
    output.setSampleBufferDelegate(nil, queue: nil)
    queue.sync { session.stopRunning() }
    return batch.complete ? batch : nil
  }

  @objc func stop() { NSApp.stopModal() }
  func windowWillClose(_ notification: Notification) { stop() }

  func captureOutput(
    _ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer,
    from connection: AVCaptureConnection
  ) {
    let now = ProcessInfo.processInfo.systemUptime
    guard now - lastFrame > 0.2 else { return }
    lastFrame = now
    let request = VNDetectBarcodesRequest()
    request.symbologies = [.qr]
    try? VNImageRequestHandler(cmSampleBuffer: sampleBuffer, options: [:]).perform([request])
    guard let raw = request.results?.first?.payloadStringValue else { return }
    DispatchQueue.main.async {
      guard NSApp.modalWindow === self.panel else { return }
      do {
        try self.batch.scan(raw)
        if self.batch.complete {
          self.stop()
        } else {
          self.status.stringValue =
            "Scanned \(self.batch.pages.count) of \(self.batch.count). Show the next QR code."
        }
      } catch { self.status.stringValue = error.localizedDescription }
    }
  }
}
