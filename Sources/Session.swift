import AppKit
import Darwin
import LocalAuthentication
import Security

// Only display values leave the helper. Setup keys stay in the session process.
struct DisplayCode: Codable {
  let id: UUID
  let name: String
  let code: String
  init(_ account: Account, at seconds: UInt64) {
    id = account.id
    name = account.name
    code = account.code(at: seconds)
  }
}

struct CodeCache {
  private let accounts: [Account]
  private(set) var step: UInt64?
  private var values = [DisplayCode]()
  init(load: () throws -> [Account]) rethrows {
    accounts = try load().sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
  }

  mutating func codes(at seconds: UInt64) -> [DisplayCode] {
    if step != seconds / 30 {
      values = accounts.map { DisplayCode($0, at: seconds) }
      step = seconds / 30
    }
    return values
  }
}

extension Vault {
  // Called directly only by the authenticated helper, which cannot query its own socket.
  static func readKeychain() throws -> [Account] {
    var request = query
    request[kSecMatchSearchList as String] = [try defaultKeychain()]
    request[kSecReturnData as String] = true
    var item: CFTypeRef?
    let status = SecItemCopyMatching(request as CFDictionary, &item)
    if status == errSecItemNotFound { return [] }
    try check(status)
    guard let data = item as? Data else { throw Failure("Cannot read account data.") }
    return try JSONDecoder().decode([Account].self, from: data)
  }
}

// All scheduling runs on the helper's main thread. A newer copy supersedes
// the previous timer. Only the pasteboard generation is retained.
final class ClipboardCleanup {
  private var timer: Timer?
  private var latest: Int?
  private let clear: (Int) -> Void
  init(
    current: @escaping () -> Int = { NSPasteboard.general.changeCount },
    erase: @escaping () -> Void = { NSPasteboard.general.clearContents() }
  ) {
    self.clear = { change in
      if current() == change { erase() }
    }
  }

  func schedule(_ change: Int, after delay: TimeInterval = 30) {
    if let latest, latest >= change { return }
    latest = change
    timer?.invalidate()
    timer = Timer.scheduledTimer(withTimeInterval: delay, repeats: false) { [weak self] _ in
      self?.timer = nil
      self?.clear(change)
    }
  }

  func finish() {
    while let timer {
      RunLoop.current.run(mode: .default, before: timer.fireDate.addingTimeInterval(0.01))
    }
  }
}

// Only an authenticated instance listens. No secrets or reusable unlock
// tickets cross the socket. Verify the peer's running code before trusting it.
enum Session {
  static let duration: Duration = .seconds(300)
  static let path: String = {
    var directory = [CChar](repeating: 0, count: Int(PATH_MAX))
    guard confstr(_CS_DARWIN_USER_TEMP_DIR, &directory, directory.count) > 0 else { return "" }
    return String(cString: directory) + "auth-session.sock"
  }()
  static let locked: JSON = [
    "items": [
      [
        "uid": "unlock", "title": "Unlock Authenticator",
        "subtitle": "Return to authenticate for five minutes, then reopen Alfred",
        "arg": "unlock", "variables": ["auth_action": "unlock"],
      ]
    ]
  ]

  static func withAddress(_ body: (UnsafePointer<sockaddr>, socklen_t) -> Int32) -> Int32 {
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    guard !path.isEmpty, path.utf8.count < MemoryLayout.size(ofValue: address.sun_path) else {
      return -1
    }
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path.utf8) }
    return withUnsafePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        body($0, socklen_t(MemoryLayout<sockaddr_un>.size))
      }
    }
  }

  static func trusted(_ fd: Int32) -> Bool {
    var token = audit_token_t()
    var length = socklen_t(MemoryLayout.size(ofValue: token))
    guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0,
      token.val.1 == geteuid()
    else { return false }
    let attributes = [kSecGuestAttributeAudit as String: Data(bytes: &token, count: Int(length))]
    var peer: SecCode?
    var own: SecCode?
    let flags = SecCSFlags()
    guard
      SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, flags, &peer)
        == errSecSuccess,
      let peer, SecCodeCopySelf(flags, &own) == errSecSuccess, let own,
      SecCodeCheckValidity(peer, flags, nil) == errSecSuccess
    else { return false }
    func hash(_ code: SecCode) -> Data? {
      var info: CFDictionary?
      var staticCode: SecStaticCode?
      guard SecCodeCopyStaticCode(code, flags, &staticCode) == errSecSuccess, let staticCode,
        SecCodeCopySigningInformation(staticCode, flags, &info) == errSecSuccess
      else { return nil }
      return (info as? [String: Any])?[kSecCodeInfoUnique as String] as? Data
    }
    guard let expected = hash(own) else { return false }
    return hash(peer) == expected
  }

  static func configure(_ fd: Int32) {
    var yes: Int32 = 1
    var timeout = timeval(tv_sec: 0, tv_usec: 400000)
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout.size(ofValue: yes)))
    setsockopt(
      fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
    setsockopt(
      fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
  }

  private static func withPeer<T>(_ action: (Int32) -> T?) -> T? {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return nil }
    defer { close(fd) }
    configure(fd)
    guard withAddress({ connect(fd, $0, $1) }) == 0, trusted(fd) else { return nil }
    return action(fd)
  }

  static func availableCodes() -> [DisplayCode]? { withPeer(receiveCodes) }

  static func codes() throws -> [DisplayCode] {
    guard let values = availableCodes() else {
      throw Failure("Session unavailable. Reopen auth to unlock.")
    }
    return values
  }

  static func receiveCodes(_ fd: Int32) -> [DisplayCode]? {
    var request: UInt8 = 3
    guard send(fd, &request, 1, 0) == 1 else { return nil }
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 8192)
    while data.count <= 4 * 1024 * 1024 {
      let count = recv(fd, &buffer, 8192, 0)
      if count < 0 { return nil }
      if count == 0 { return try? JSONDecoder().decode([DisplayCode].self, from: data) }
      data.append(contentsOf: buffer.prefix(count))
    }
    return nil
  }

  static func scheduleCleanup(_ change: Int) -> Bool {
    withPeer { sendCleanup($0, change: change) } ?? false
  }

  static func sendCleanup(_ fd: Int32, change: Int) -> Bool {
    var request: UInt8 = 5
    var value = change
    var ack: UInt8 = 0
    return send(fd, &request, 1, 0) == 1
      && send(fd, &value, MemoryLayout<Int>.size, 0) == MemoryLayout<Int>.size
      && recv(fd, &ack, 1, 0) == 1 && ack == request
  }

  static func refresh() throws {
    let received = withPeer { fd -> Bool in
      var request: UInt8 = 4
      var ack: UInt8 = 0
      return send(fd, &request, 1, 0) == 1 && recv(fd, &ack, 1, 0) == 1 && ack == 4
    }
    guard received == true else {
      _ = active(lock: true)
      throw Failure("Saved changes. Lock and reopen Authenticator to refresh your accounts.")
    }
  }

  static func active(lock: Bool = false) -> Bool {
    withPeer { checkPeer($0, lock: lock) } ?? false
  }

  static func checkPeer(_ fd: Int32, lock: Bool) -> Bool {
    var request: UInt8 = lock ? 2 : 1
    var response: UInt8 = 0
    return send(fd, &request, 1, 0) == 1 && recv(fd, &response, 1, 0) == 1 && response == request
  }

  static func require() throws {
    guard active() else {
      throw Failure("Authenticator is locked. Type auth and press Return to unlock.")
    }
  }

  static func unlock() throws {
    if active() { return }
    NSApplication.shared.setActivationPolicy(.accessory)
    NSApp.activate(ignoringOtherApps: true)
    let context = LAContext()
    guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
      throw Failure(
        "macOS authentication unavailable. Check your login password or Touch ID settings.")
    }
    let ready = DispatchSemaphore(value: 0)
    var success = false
    context.evaluatePolicy(
      .deviceOwnerAuthentication, localizedReason: "Unlock Authenticator for five minutes"
    ) { ok, _ in
      success = ok
      ready.signal()
    }
    while ready.wait(timeout: .now()) != .success {
      RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.05))
    }
    guard success else { return }
    let cleanup = ClipboardCleanup()
    // Close the socket and release the account cache before waiting for a late copy.
    defer { cleanup.finish() }
    try serve(until: ContinuousClock.now + duration, cleanup: cleanup)
  }

  private static func serve(until deadline: ContinuousClock.Instant, cleanup: ClipboardCleanup)
    throws
  {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    let failure = Failure("Cannot start the unlock session. Try auth again.")
    guard fd >= 0 else { throw failure }
    defer { close(fd) }
    if active() { return }
    unlink(path)
    guard withAddress({ bind(fd, $0, $1) }) == 0 else { throw failure }
    defer { unlink(path) }
    guard chmod(path, 0o600) == 0, listen(fd, 8) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
      throw failure
    }
    try listenForRequests(fd, until: deadline, load: Vault.readKeychain) { listener, cache in
      let client = accept(listener, nil, nil)
      guard client >= 0 else { return false }
      defer { close(client) }
      configure(client)
      _ = fcntl(client, F_SETFL, 0)
      guard trusted(client) else { return false }
      return try respond(
        client, until: deadline, cache: &cache, reload: Vault.readKeychain,
        cleanup: cleanup)
    }
  }

  static func listenForRequests(
    _ fd: Int32, until deadline: ContinuousClock.Instant,
    load: () throws -> [Account], handle: @escaping (Int32, inout CodeCache) throws -> Bool
  ) throws {
    let workspace = NSWorkspace.shared.notificationCenter
    var stopped = false
    func stop() {
      stopped = true
      CFRunLoopStop(CFRunLoopGetMain())
    }
    let observers = [
      NSWorkspace.willSleepNotification, NSWorkspace.sessionDidResignActiveNotification,
      NSWorkspace.screensDidSleepNotification,
    ].map { name in
      workspace.addObserver(forName: name, object: nil, queue: .main) { _ in stop() }
    }
    let center = DistributedNotificationCenter.default()
    let lockObserver = center.addObserver(
      forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main
    ) { _ in stop() }
    defer {
      center.removeObserver(lockObserver)
      for observer in observers { workspace.removeObserver(observer) }
    }
    var cache = try CodeCache(load: load)
    var failureDuringRefresh: Error?
    // Dispatch owns the duplicate until cancellation completes. The original
    // descriptor and socket path are released synchronously on session exit.
    let listener = dup(fd)
    guard listener >= 0 else { throw Failure("Cannot monitor the unlock session.") }
    let source = DispatchSource.makeReadSource(fileDescriptor: listener, queue: .main)
    source.setCancelHandler { close(listener) }
    source.setEventHandler {
      guard !stopped, ContinuousClock.now < deadline else {
        stop()
        return
      }
      do {
        if try handle(listener, &cache) { stop() }
      } catch {
        failureDuringRefresh = error
        stop()
      }
    }
    source.resume()
    defer {
      stopped = true
      source.cancel()
      cache = CodeCache { [] }
    }
    while !stopped && ContinuousClock.now < deadline {
      let remaining = ContinuousClock.now.duration(to: deadline).components
      let seconds = Double(remaining.seconds) + Double(remaining.attoseconds) / 1e18
      CFRunLoopRunInMode(.defaultMode, seconds, false)
    }
    if let failureDuringRefresh { throw failureDuringRefresh }
  }

  static func respond(
    _ client: Int32, until deadline: ContinuousClock.Instant,
    cache: inout CodeCache, reload: () throws -> [Account], cleanup: ClipboardCleanup? = nil
  ) rethrows -> Bool {
    var request: UInt8 = 0
    guard recv(client, &request, 1, 0) == 1 else { return false }
    guard ContinuousClock.now < deadline else { return true }
    switch request {
    case 1, 2:
      _ = send(client, &request, 1, 0)
      return request == 2
    case 3:
      let values = cache.codes(at: UInt64(Date().timeIntervalSince1970))
      guard let data = try? JSONEncoder().encode(values) else { return false }
      data.withUnsafeBytes { bytes in
        var sent = 0
        while sent < bytes.count && ContinuousClock.now < deadline {
          let n = send(client, bytes.baseAddress!.advanced(by: sent), bytes.count - sent, 0)
          if n <= 0 { break }
          sent += n
        }
      }
    case 4:
      _ = send(client, &request, 1, 0)
      cache = try CodeCache(load: reload)
    case 5:
      var change = 0
      let size = MemoryLayout<Int>.size
      guard let cleanup, recv(client, &change, size, MSG_WAITALL) == size,
        ContinuousClock.now < deadline
      else { return false }
      cleanup.schedule(change)
      _ = send(client, &request, 1, 0)
    default: break
    }
    return false
  }
}
