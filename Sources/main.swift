import Foundation

let args = CommandLine.arguments
if args.count > 1 && args[1] == "list" {
  let output = search(
    args.count > 2 ? args[2] : "", active: { Session.active() },
    load: Session.availableCodes)
  FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: output))
} else if args.count > 1 {
  do { try act(launchAction(Array(args.dropFirst()))) } catch {
    dialog("Authenticator", error.localizedDescription)
  }
}
