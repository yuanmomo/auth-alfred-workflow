import CryptoKit
import Foundation

struct Failure: LocalizedError {
  let errorDescription: String?
  init(_ message: String) { errorDescription = message }
}

struct Account: Codable, Equatable {
  var id = UUID()
  var name: String
  var secret: Data
  var algorithm: UInt64 = 1
  var digits = 6

  func code(at seconds: UInt64) -> String {
    let key = SymmetricKey(data: secret)
    let bytes = withUnsafeBytes(of: (seconds / 30).bigEndian) { Data($0) }
    let hash: [UInt8]
    switch algorithm {
    case 2: hash = Array(HMAC<SHA256>.authenticationCode(for: bytes, using: key))
    case 3: hash = Array(HMAC<SHA512>.authenticationCode(for: bytes, using: key))
    default: hash = Array(HMAC<Insecure.SHA1>.authenticationCode(for: bytes, using: key))
    }
    let offset = Int(hash.last! & 15)
    let n = hash[offset..<offset + 4].reduce(0) { ($0 << 8) | Int($1) } & 0x7fff_ffff
    return String(format: "%0*d", digits, n % (digits == 8 ? 100_000_000 : 1_000_000))
  }
}

func base32(_ input: String) throws -> Data {
  let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)
  var result = Data()
  var bits = 0
  var value = 0
  let invalid = Failure("Enter a valid Base32 setup key.")
  for c in input.uppercased().filter({ !$0.isWhitespace }).trimmingCharacters(
    in: CharacterSet(charactersIn: "=")
  ).utf8 {
    guard let index = alphabet.firstIndex(of: c) else { throw invalid }
    value = (value << 5) | index
    bits += 5
    if bits >= 8 {
      bits -= 8
      result.append(UInt8(value >> bits))
      value &= (1 << bits) - 1
    }
  }
  guard !result.isEmpty, bits < 5, value == 0 else { throw invalid }
  return result
}

// Google Authenticator's MigrationPayload only needs varints and length-delimited fields.
private struct Message {
  var numbers = [UInt64: UInt64]()
  var fields = [UInt64: [Data]]()
  init(_ bytes: Data) throws {
    var index = bytes.startIndex
    let invalid = Failure("Invalid Authenticator export.")
    func number() throws -> UInt64 {
      var n: UInt64 = 0
      for shift in stride(from: 0, through: 63, by: 7) {
        guard index < bytes.endIndex else { throw invalid }
        let b = bytes[index]
        index += 1
        guard shift < 63 || b <= 1 else { throw invalid }
        n |= UInt64(b & 127) << shift
        if b < 128 { return n }
      }
      throw invalid
    }
    while index < bytes.endIndex {
      let tag = try number()
      let key = tag >> 3
      switch tag & 7 {
      case 0: numbers[key] = try number()
      case 2:
        let size = try number()
        guard size <= UInt64(bytes.endIndex - index) else { throw invalid }
        fields[key, default: []].append(bytes.subdata(in: index..<index + Int(size)))
        index += Int(size)
      default: throw invalid
      }
    }
  }
  func string(_ key: UInt64) -> String {
    String(data: fields[key]?.first ?? Data(), encoding: .utf8)?.trimmingCharacters(
      in: .whitespacesAndNewlines) ?? ""
  }
}

struct Batch {
  var id: UInt64?
  private(set) var version: UInt64?
  var count = 0
  var pages = [UInt64: [Account]]()
  var skipped = 0
  var complete: Bool { count > 0 && pages.count == count }
  var accounts: [Account] { pages.keys.sorted().flatMap { pages[$0]! } }

  mutating func scan(_ raw: String) throws {
    guard let url = URLComponents(string: raw), url.scheme == "otpauth-migration",
      url.host == "offline",
      let encoded = url.queryItems?.first(where: { $0.name == "data" })?.value,
      let data = Data(base64Encoded: encoded)
    else { throw Failure("Scan a Google Authenticator export QR code.") }
    let page = try Message(data)
    // Accept compatible protobuf revisions by validating their layout and
    // individual OTP parameters. A default page count denotes a single QR.
    let revision = page.numbers[2] ?? 1
    let total = max(1, page.numbers[3] ?? 1)
    let index = page.numbers[4] ?? 0
    let batch = page.numbers[5] ?? 0
    guard total <= 1000, index < total else {
      throw Failure(
        "Invalid QR page (v\(revision), index \(index), count \(total)). Restart export.")
    }
    guard let entries = page.fields[1], !entries.isEmpty else {
      throw Failure("No accounts found in export v\(revision). Select accounts and export again.")
    }
    guard id == nil || (id == batch && count == Int(total) && version == revision) else {
      throw Failure("Different export detected. Restart sync to switch exports.")
    }
    if pages[index] != nil { return }
    var items = [Account]()
    for entry in entries {
      let otp = try Message(entry)
      let issuer = otp.string(3)
      let label = otp.string(2)
      let name =
        issuer.isEmpty || label.hasPrefix(issuer + ":")
        ? label : (label.isEmpty ? issuer : issuer + ": " + label)
      let algorithm = otp.numbers[4] ?? 1
      let digits = otp.numbers[5] ?? 1
      guard otp.numbers[6] == 2, (1...3).contains(algorithm), (1...2).contains(digits),
        let secret = otp.fields[1]?.first, !secret.isEmpty, !name.isEmpty
      else { continue }
      items.append(
        Account(name: name, secret: secret, algorithm: algorithm, digits: digits == 2 ? 8 : 6))
    }
    version = revision
    id = batch
    count = Int(total)
    pages[index] = items
    skipped += entries.count - items.count
  }
}

struct Merge {
  var result: [Account]
  var added = [String](), updated = [String]()
  var unchanged = 0
  init(_ old: [Account], _ incoming: [Account]) throws {
    result = old
    var seen = [String: Account]()
    for var item in incoming {
      if let i = result.firstIndex(where: { $0.name == item.name }) {
        item.id = result[i].id
        if item == result[i] {
          seen[item.name] = item
          unchanged += 1
          continue
        }
        if seen[item.name] != nil {
          throw Failure(
            "Two different keys share the name \(item.name). Give them distinct names before syncing."
          )
        }
        updated.append(item.name)
        result[i] = item
      } else {
        added.append(item.name)
        result.append(item)
      }
      seen[item.name] = item
    }
  }
}
