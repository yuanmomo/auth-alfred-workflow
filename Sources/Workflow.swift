import AppKit
import Security

enum Vault {
  static let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: "local.momo.alfred.auth",
    kSecAttrAccount as String: "Authenticator accounts",
  ]
  static func check(_ status: OSStatus) throws {
    if status != errSecSuccess {
      throw Failure("Keychain error \(status). Check access to your login keychain.")
    }
  }
  // Target the default file keychain explicitly. Searching the entire list can
  // return errSecParam if a keychain in the search list is unavailable.
  static func defaultKeychain() throws -> SecKeychain {
    var keychain: SecKeychain?
    try check(SecKeychainCopyDefault(&keychain))
    guard let keychain else { throw Failure("No default keychain available.") }
    return keychain
  }
  static func load() throws -> [Account] {
    try Session.require()
    let accounts = try readKeychain()
    try Session.require()
    return accounts
  }
  static func save(_ accounts: [Account], replacing original: [Account]) throws {
    guard try load() == original else {
      throw Failure("Accounts changed during review. Try again.")
    }
    let values = [kSecValueData as String: try JSONEncoder().encode(accounts)]
    let keychain = try defaultKeychain()
    try Session.require()
    var request = query
    request[kSecMatchSearchList as String] = [keychain]
    let status = SecItemUpdate(request as CFDictionary, values as CFDictionary)
    if status == errSecItemNotFound {
      var insert = query.merging(values) { _, v in v }
      insert[kSecUseKeychain as String] = keychain
      try check(SecItemAdd(insert as CFDictionary, nil))
    } else {
      try check(status)
    }
    try Session.refresh()
  }
}

typealias JSON = [String: Any]
func search(_ query: String, active: () -> Bool, load: () -> [DisplayCode]?)
  -> JSON
{
  let q = query.trimmingCharacters(in: .whitespacesAndNewlines)
  let words = q.split(maxSplits: 2, whereSeparator: { $0.isWhitespace })
  let command = words.first?.lowercased() == "c"
  let prefix = words.count > 1 ? words[1].lowercased() : ""
  if !command || prefix == "remove" {
    // A verified response also establishes that the session is unlocked.
    guard let accounts = load() else { return Session.locked }
    let filter = command ? (words.count > 2 ? String(words[2]) : "") : q
    return results(accounts, filter, now: UInt64(Date().timeIntervalSince1970), remove: command)
  }
  let unlocked = active()
  let commands = [
    ("sync", "Scan Google Authenticator export"),
    ("add", "Add a setup key"),
    ("remove", "Choose an account to remove"),
    ("settings", "Clipboard settings"),
    unlocked ? ("lock", "Lock Authenticator now") : ("unlock", "Unlock for five minutes"),
  ]
  var rows = [JSON]()
  for (name, label) in commands where words.count <= 2 && name.hasPrefix(prefix) {
    var row: JSON = [
      "uid": "command-" + name, "title": "auth c " + name,
      "subtitle": label, "autocomplete": "c " + name,
    ]
    if !unlocked && name != "unlock" {
      row["subtitle"] = label + " · Return to unlock, then repeat the command"
      row["arg"] = "unlock"
      row["variables"] = ["auth_action": "unlock"]
    } else if name == "remove" {
      row["valid"] = false
      row["subtitle"] = "Tab to choose an account for removal"
    } else {
      row["arg"] = name
      row["variables"] = ["auth_action": name]
    }
    rows.append(row)
  }
  if rows.isEmpty {
    let message =
      prefix == "lock" && !unlocked
      ? "Authenticator is already locked"
      : (prefix == "unlock" && unlocked
        ? "Authenticator is already unlocked" : "No matching command")
    rows.append(["title": message, "subtitle": "Type auth c to see commands", "valid": false])
  }
  return ["items": rows, "skipknowledge": true]
}

func results(_ accounts: [DisplayCode], _ filter: String, now: UInt64, remove: Bool = false) -> JSON
{
  var rows = [JSON]()
  for a in accounts
  where filter.isEmpty || a.name.localizedCaseInsensitiveContains(filter) {
    let id = a.id.uuidString
    if remove {
      rows.append([
        "uid": "remove-" + id, "title": "Remove " + a.name, "subtitle": "Return to review removal",
        "arg": "remove-" + id,
        "variables": ["auth_action": "remove-" + id],
      ])
    } else {
      let code = a.code
      let half = code.count / 2
      rows.append([
        "uid": "account-" + id,
        "title": "\(a.name)    \(code.prefix(half)) \(code.suffix(half))",
        "subtitle": "↵ Copy  ·  ⌘↵ Paste  ·  \(30-now%30)s remaining", "arg": "copy-" + id,
        "variables": ["auth_action": "copy-" + id],
        "mods": [
          "cmd": [
            "valid": true, "arg": "paste-" + id, "variables": ["auth_action": "paste-" + id],
            "subtitle": "Paste into the active app",
          ]
        ],
      ])
    }
  }
  let countdown = !remove && !rows.isEmpty
  if rows.isEmpty {
    rows.append([
      "uid": "no-matches", "title": "No matching accounts", "subtitle": "Type auth c for commands",
      "valid": false,
    ])
  }
  var payload: JSON = ["items": rows, "skipknowledge": true]
  if countdown { payload["rerun"] = 1 }
  return payload
}

@discardableResult
func dialog(_ title: String, _ message: String, _ action: String? = nil, view: NSView? = nil)
  -> Bool
{
  NSApplication.shared.setActivationPolicy(.accessory)
  NSApp.activate(ignoringOtherApps: true)
  let alert = NSAlert()
  alert.messageText = title
  alert.informativeText = message
  alert.accessoryView = view
  alert.addButton(withTitle: action ?? "OK")
  if action != nil { alert.addButton(withTitle: "Cancel") }
  return alert.runModal() == .alertFirstButtonReturn
}

func review(_ incoming: [Account], skipped: Int = 0) throws {
  let old = try Vault.load()
  let merge = try Merge(old, incoming)
  let summary =
    "\(merge.added.count) new · \(merge.updated.count) changed · \(merge.unchanged) unchanged · \(skipped) unsupported"
  let lines = merge.updated.map { "Replace key for " + $0 } + merge.added.map { "Add " + $0 }
  if lines.isEmpty {
    dialog("No changes", summary)
    return
  }
  let scroll = NSScrollView(
    frame: NSRect(x: 0, y: 0, width: 420, height: min(230, 40 + lines.count * 20)))
  let text = NSTextView(frame: scroll.bounds)
  text.isEditable = false
  text.isVerticallyResizable = true
  text.string = lines.joined(separator: "\n")
  scroll.documentView = text
  scroll.hasVerticalScroller = true
  if dialog(
    "Review accounts", summary + "\nMissing accounts will be kept.",
    merge.updated.isEmpty ? "Add" : "Apply and replace", view: scroll)
  {
    try Vault.save(merge.result, replacing: old)
  }
}

let keepClipboard = "retainCodes"
func launchAction(_ arguments: [String]) throws -> String {
  let prefix = "--auth-action="
  let actions = arguments.filter { $0.hasPrefix(prefix) }
  guard actions.count == 1 else {
    throw Failure("Run auth c sync, auth c add or select an account in Alfred.")
  }
  let command = actions[0].dropFirst(prefix.count).trimmingCharacters(in: .whitespacesAndNewlines)
  if ["sync", "add", "settings", "lock", "unlock"].contains(command) { return command }
  let parts = command.split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false)
  guard parts.count == 2, ["copy", "paste", "remove"].contains(String(parts[0])),
    UUID(uuidString: String(parts[1])) != nil
  else {
    throw Failure("Alfred sent an invalid action. Reopen Alfred and select the result again.")
  }
  return command
}

func act(_ command: String) throws {
  if command == "unlock" {
    try Session.unlock()
    return
  }
  if command == "lock" {
    _ = Session.active(lock: true)
    return
  }
  switch command {
  case "sync":
    try Session.require()
    NSApplication.shared.setActivationPolicy(.accessory)
    NSApp.activate(ignoringOtherApps: true)
    if let batch = try Scanner().run() { try review(batch.accounts, skipped: batch.skipped) }
  case "add":
    try Session.require()
    let name = NSTextField()
    let key = NSSecureTextField()
    name.placeholderString = "Provider and account"
    key.placeholderString = "Base32 setup key"
    let stack = NSStackView(views: [name, key])
    stack.orientation = .vertical
    stack.frame = NSRect(x: 0, y: 0, width: 340, height: 60)
    for field in [name, key] { field.widthAnchor.constraint(equalToConstant: 340).isActive = true }
    guard dialog("Add account", "6 digits · SHA-1 · 30 seconds", "Review", view: stack) else {
      return
    }
    let label = name.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !label.isEmpty else { throw Failure("Enter an account name.") }
    try review([Account(name: label, secret: try base32(key.stringValue))])
  case "settings":
    try Session.require()
    let toggle = NSButton(
      checkboxWithTitle: "Clear copied codes after 30 seconds", target: nil, action: nil)
    toggle.state = UserDefaults.standard.bool(forKey: keepClipboard) ? .off : .on
    toggle.sizeToFit()
    if dialog(
      "Clipboard settings", "Newer clipboard contents are always preserved.", "Save", view: toggle)
    {
      UserDefaults.standard.set(toggle.state == .off, forKey: keepClipboard)
    }
  default:
    let parts = command.split(separator: "-", maxSplits: 1)
    guard parts.count == 2 else { throw Failure("Invalid action.") }
    if parts[0] == "remove" {
      let old = try Vault.load()
      guard let a = old.first(where: { $0.id.uuidString == parts[1] }) else {
        throw Failure("Account unavailable.")
      }
      if dialog("Remove \(a.name)?", "Only the local copy will be removed.", "Remove") {
        try Vault.save(old.filter { $0.id != a.id }, replacing: old)
      }
      return
    }
    guard parts[0] == "copy" || parts[0] == "paste" else { return }
    let paste = parts[0] == "paste"
    let allowed = !paste || CGPreflightPostEventAccess()
    guard let selected = try Session.codes().first(where: { $0.id.uuidString == parts[1] }) else {
      throw Failure("Account unavailable.")
    }
    let board = NSPasteboard.general
    board.clearContents()
    board.setData(Data(), forType: .init("org.nspasteboard.ConcealedType"))
    board.setData(Data(), forType: .init("org.nspasteboard.TransientType"))
    board.setString(selected.code, forType: .string)
    let change = board.changeCount
    if paste && allowed {
      for down in [true, false] {
        let event = CGEvent(keyboardEventSource: nil, virtualKey: 9, keyDown: down)
        event?.flags = .maskCommand
        event?.post(tap: .cghidEventTap)
      }
    }
    if !UserDefaults.standard.bool(forKey: keepClipboard),
      !Session.scheduleCleanup(change)
    {
      // The session may have ended between fetching the code and copying it.
      let fallback = ClipboardCleanup()
      fallback.schedule(change)
      fallback.finish()
    }
    if !allowed { _ = CGRequestPostEventAccess() }
  }
}
