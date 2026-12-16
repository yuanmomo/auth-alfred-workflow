import Foundation

func rejects(_ body: () throws -> Void) {
  do {
    try body()
    fatalError("Expected failure")
  } catch {}
}

// RFC 6238 Appendix B, Unix time 59.
let seed = String(repeating: "1234567890", count: 7)
for (algorithm, length, expected) in [
  (1, 20, "94287082"), (2, 32, "46119246"), (3, 64, "90693936"),
] {
  let a = Account(
    name: "Test", secret: Data(seed.prefix(length).utf8), algorithm: UInt64(algorithm), digits: 8)
  precondition(a.code(at: 59) == expected)
}
let key = try base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
precondition(key == Data(seed.prefix(20).utf8))
rejects { _ = try base32("xyz!") }
let a = Account(name: "GitHub: work", secret: key)
let b = Account(name: "Other", secret: Data([1]))
func results(_ accounts: [Account], _ query: String, now: UInt64) -> JSON {
  var sorted = CodeCache { accounts }
  return results(sorted.codes(at: now), query, now: now, remove: false)
}
let rows = results([a, b], "git", now: 59)["items"] as! [JSON]
precondition(rows.count == 1 && rows[0]["title"] as! String == "GitHub: work    287 082")
precondition(rows[0]["arg"] as! String == "copy-" + a.id.uuidString)
precondition((results([a, b], "", now: 60)["items"] as! [JSON]).count == 2)

func page(_ index: UInt8, batch: UInt8 = 12, type: UInt8 = 2, version: UInt8 = 1, total: UInt8 = 2)
  -> String
{
  var entry = Data([10, 20]) + key
  entry += Data([18, 4]) + Data("work".utf8)
  entry += Data([26, 6]) + Data("GitHub".utf8)
  entry += Data([32, 1, 40, 1, 48, type])
  let data =
    Data([10, UInt8(entry.count)]) + entry + Data([16, version, 24, total, 32, index, 40, batch])
  return "otpauth-migration://offline?data="
    + data.base64EncodedString().replacingOccurrences(of: "=", with: "%3D")
}
var batch = Batch()
try batch.scan(page(1))
try batch.scan(page(1))
precondition(!batch.complete && batch.accounts.count == 1)
rejects { try batch.scan(page(0, batch: 13)) }
rejects { try batch.scan("otpauth-migration://offline?data=Cv8=") }
try batch.scan(page(0, type: 1))
precondition(batch.complete && batch.skipped == 1)
let same = try Merge([a, b], batch.accounts)
precondition(same.unchanged == 1 && same.result == [a, b])
var changed = a
changed.secret = Data([2])
let update = try Merge([a], [changed, b])
precondition(
  update.result == [changed, b] && update.updated == [a.name] && update.added == [b.name])
rejects { _ = try Merge([a], [a, changed]) }
print("Passed TOTP, Base32, Alfred results, export parsing, batch validation and merge tests.")

for command in ["sync", "add", "settings"] {
  let row =
    (search("c " + command, active: { true }, load: { fatalError() })["items"] as! [JSON])[
      0]
  let action = (row["variables"] as! [String: String])["auth_action"]!
  let parsed = try launchAction([
    "-psn_0_123", "--auth-action=" + action, "-AppleLanguages", "(en)",
  ])
  precondition(parsed == command)
}
for verb in ["copy", "remove", "paste"] {
  let command = verb + "-" + a.id.uuidString
  let parsed = try launchAction(["--auth-action=" + command])
  precondition(parsed == command)
}
rejects { _ = try launchAction(["-psn_123"]) }
rejects { _ = try launchAction(["--auth-action="]) }
rejects { _ = try launchAction(["--auth-action=copy-bad"]) }
print("Passed scanner and account action routing tests.")

for revision: UInt8 in [0, 1, 2, 3, 7] {
  for size: UInt8 in [0, 1] {
    var single = Batch()
    try single.scan(page(0, version: revision, total: size))
    precondition(single.complete && single.accounts.count == 1)
    precondition(single.accounts[0].code(at: 59) == "287082")
  }
}
var newer = Batch()
rejects { try newer.scan(page(2, version: 2)) }
rejects { try newer.scan("otpauth-migration://offline?data=EAIYAQ==") }
try newer.scan(page(0, version: 2))
rejects { try newer.scan(page(1, version: 1)) }
precondition(!newer.complete)
try newer.scan(page(1, version: 2))
precondition(newer.complete && newer.accounts.count == 2)
print("Passed compatible export revisions, page bounds and mixed-version rejection.")

// Selection follows the same account across countdown ticks and code changes.
let initial = results([b, a], "", now: 58)
precondition(initial["skipknowledge"] as? Bool == true)
let selectedID = "account-" + b.id.uuidString
for second: UInt64 in [58, 59, 60, 61] {
  let payload = results([b, a], "", now: second)
  let items = payload["items"] as! [JSON]
  precondition(payload["rerun"] as? Int == 1)
  precondition(items.map { $0["uid"] as! String } == ["account-" + a.id.uuidString, selectedID])
  precondition(items[1]["arg"] as? String == "copy-" + b.id.uuidString)
}
let filtered = results([a, b], "other", now: 61)["items"] as! [JSON]
precondition(filtered[0]["uid"] as? String == selectedID)
print("Passed stable selection across refresh, rollover and filtering.")

let all = try Merge([a, b], [a, b, Account(name: "Third", secret: Data([3]))])
precondition(all.unchanged == 2 && all.added == ["Third"] && all.result.count == 3)
precondition(all.result.prefix(2) == [a, b])
print("Passed full sync with two existing accounts.")

precondition(Session.duration == .seconds(300))
precondition(!Session.path.isEmpty && Session.path.utf8.count < 104)
let lockedRows = Session.locked["items"] as! [JSON]
precondition(lockedRows.count == 1 && lockedRows[0]["arg"] as? String == "unlock")
for command in ["unlock", "lock"] {
  let parsed = try launchAction(["--auth-action=" + command])
  precondition(parsed == command)
}
func testSession(lock: Bool, expired: Bool) {
  var pair: [Int32] = [-1, -1]
  precondition(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
  let client = pair[0]
  let server = pair[1]
  Session.configure(client)
  Session.configure(server)
  let done = DispatchSemaphore(value: 0)
  DispatchQueue.global().async {
    var cache = CodeCache { [] }
    precondition(Session.trusted(server))
    let stop = Session.respond(
      server, until: ContinuousClock.now + .seconds(expired ? -1 : 5), cache: &cache,
      reload: { fatalError() })
    precondition(stop == (lock || expired))
    close(server)
    done.signal()
  }
  precondition(Session.checkPeer(client, lock: lock) == !expired)
  close(client)
  done.wait()
}
testSession(lock: false, expired: false)
testSession(lock: true, expired: false)
testSession(lock: false, expired: true)
print("Passed peer validation, session checks, lock and expiry.")

func menu(_ query: String, unlocked: Bool = true) -> [JSON] {
  search(
    query, active: { unlocked },
    load: {
      if !unlocked { return nil }
      fatalError("Unexpected load")
    })["items"]
    as! [JSON]
}
precondition(menu("c").count == 5)
precondition(menu(" C   sy ")[0]["arg"] as? String == "sync")
precondition(menu("c remove", unlocked: false)[0]["arg"] as? String == "unlock")
precondition(menu("c sync", unlocked: false)[0]["arg"] as? String == "unlock")
precondition(menu("c lock")[0]["arg"] as? String == "lock")
precondition(menu("c xyz")[0]["valid"] as? Bool == false)
let named = Account(name: "Cloud Sync Lock Add Remove Settings", secret: key)
for word in ["", "cloud", "sync", "lock", "add", "remove", "settings"] {
  let items =
    search(
      word, active: { fatalError("Duplicate session check") }, load: { [DisplayCode(named, at: 1)] }
    )["items"]
    as! [JSON]
  precondition(items.count == 1 && items[0]["arg"] as? String == "copy-" + named.id.uuidString)
}
let removals =
  search(
    "c remove cloud sync", active: { fatalError("Duplicate session check") },
    load: { [a, named].map { DisplayCode($0, at: 1) } })["items"]
  as! [JSON]
precondition(
  removals.count == 1 && removals[0]["arg"] as? String == "remove-" + named.id.uuidString)
print("Passed search, command menu, locked access and removal routing.")

var loads = 0
var cache = CodeCache {
  loads += 1
  return [a]
}
for second: UInt64 in 30...89 {
  let display = cache.codes(at: second)
  let row = (results(display, "", now: second)["items"] as! [JSON])[0]
  precondition((row["subtitle"] as! String).contains("\(30-second%30)s remaining"))
  precondition(cache.step == second / 30 && display[0].code == a.code(at: second))
}
precondition(loads == 1)
let encodedRows = try JSONEncoder().encode(cache.codes(at: 89))
let fields = try JSONSerialization.jsonObject(with: encodedRows) as! [JSON]
precondition(Set(fields[0].keys) == ["id", "name", "code"])

func testCodes() {
  var pair: [Int32] = [-1, -1]
  precondition(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
  let client = pair[0]
  let server = pair[1]
  Session.configure(client)
  Session.configure(server)
  let done = DispatchSemaphore(value: 0)
  DispatchQueue.global().async {
    var values = CodeCache { [a] }
    var update: UInt8 = 4
    precondition(send(client, &update, 1, 0) == 1)
    let stop = Session.respond(
      server, until: .now + .seconds(5), cache: &values,
      reload: { [Account](repeating: b, count: 200) })
    precondition(!stop && recv(client, &update, 1, 0) == 1 && update == 4)
    done.signal()
    _ = Session.respond(server, until: .now + .seconds(5), cache: &values, reload: { fatalError() })
    close(server)
  }
  done.wait()
  let values = Session.receiveCodes(client)
  precondition(values?.count == 200 && values?.first?.id == b.id)
  close(client)
}
testCodes()
print(
  "Passed one load for 60 countdown ticks, code rollover, secret exclusion, edit refresh and multi-buffer transfer."
)

for query in ["", "c remove", "unmatched", "c", "c sync"] {
  let payload = search(
    query, active: { true },
    load: {
      query == "" ? nil : [DisplayCode(a, at: 1)]
    })
  precondition(payload["rerun"] == nil)
}
var reads = 0
let live = search(
  "git", active: { fatalError() },
  load: {
    reads += 1
    return [DisplayCode(a, at: 1)]
  })
precondition(reads == 1 && live["rerun"] as? Int == 1)

func testListener() throws {
  var pair: [Int32] = [-1, -1]
  precondition(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
  let client = pair[0]
  let server = pair[1]
  defer {
    close(client)
    close(server)
  }
  Session.configure(client)
  Session.configure(server)
  var calls = 0
  try Session.listenForRequests(server, until: .now + .milliseconds(100), load: { [] }) { _, _ in
    calls += 1
    return true
  }
  precondition(calls == 0)
  var generation = 10
  var erased = 0
  let cleanup = ClipboardCleanup(current: { generation }, erase: { erased += 1 })
  let done = DispatchSemaphore(value: 0)
  DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(20)) {
    precondition(Session.sendCleanup(client, change: 10))
    done.signal()
  }
  let deadline = ContinuousClock.now + .seconds(2)
  try Session.listenForRequests(server, until: deadline, load: { [b, a] }) { fd, cache in
    calls += 1
    precondition(cache.codes(at: 59).map(\.id) == [a.id, b.id])
    _ = Session.respond(
      fd, until: deadline, cache: &cache, reload: { fatalError() }, cleanup: cleanup)
    return true
  }
  precondition(calls == 1 && done.wait(timeout: .now() + 1) == .success)
  generation = 11
  cleanup.schedule(11, after: 0.02)
  cleanup.schedule(10, after: 0.01)
  cleanup.finish()
  precondition(erased == 1)
  cleanup.schedule(12, after: 0.01)
  generation = 13
  cleanup.finish()
  precondition(erased == 1)
}
try testListener()
print(
  "Passed conditional countdown, one fetch, idle expiry, listener wakeup and clipboard cleanup.")
