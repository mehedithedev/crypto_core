// Recovery key: 256 random bits plus a 24-bit checksum, shown as 14 groups of 4 Base32 letters.
import Foundation
import CryptoKit

/// Never printed: `description`, `debugDescription` and `dump` show no key material.
public struct RecoveryKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    static let checksumSize = 3
    static let groupSize = 4
    static let groupCount = 14
    static let textLength = groupSize * groupCount  // 56 letters = (32 + 3) bytes * 8 / 5
    private static let checksumLabel = Data("vault.v1.recovery-checksum".utf8)

    let key: SymmetricKey

    init(key: SymmetricKey) throws {
        guard key.bitCount == 256 else { throw VaultError.invalidArgument }
        self.key = key
    }

    // https://developer.apple.com/documentation/cryptokit/symmetrickey/init(size:)
    public static func generate() -> RecoveryKey {
        // A fresh 256-bit key always passes the size check.
        try! RecoveryKey(key: SymmetricKey(size: .bits256))
    }

    /// Accepts lowercase, spaces and dashes. Reads 0 as O, 1 as I, 8 as B (none are in the alphabet).
    public init(parsing text: String) throws {
        let normalized = Self.normalize(text)
        guard normalized.utf8.count == Self.textLength else { throw VaultError.invalidRecoveryKey }
        guard var payload = try? Base32.decode(normalized), payload.count == 32 + Self.checksumSize else {
            throw VaultError.invalidRecoveryKey
        }
        defer { Bytes.wipe(&payload) }
        var body = Data(payload.prefix(32))
        defer { Bytes.wipe(&body) }
        let sum = Data(payload.suffix(Self.checksumSize))
        guard Bytes.constantTimeEqual(Self.checksum(body), sum) else { throw VaultError.invalidRecoveryKey }
        key = SymmetricKey(data: body)
    }

    /// The 14 groups to show. Builds the text each time instead of storing it.
    public var groups: [String] {
        var payload = key.withUnsafeBytes { Data($0) }
        defer { Bytes.wipe(&payload) }
        payload.append(Self.checksum(payload))
        let text = Array(Base32.encode(payload, padding: false).utf8)
        return stride(from: 0, to: text.count, by: Self.groupSize).map {
            String(decoding: text[$0 ..< $0 + Self.groupSize], as: UTF8.self)
        }
    }

    /// Groups joined with dashes, for display only.
    public var displayString: String { groups.joined(separator: "-") }

    /// Retype check: true only if `text` parses to this same key.
    public func matches(retyped text: String) -> Bool {
        guard let other = try? RecoveryKey(parsing: text) else { return false }
        var a = key.withUnsafeBytes { Data($0) }
        var b = other.key.withUnsafeBytes { Data($0) }
        defer { Bytes.wipe(&a); Bytes.wipe(&b) }
        return Bytes.constantTimeEqual(a, b)
    }

    public var description: String { "RecoveryKey(hidden)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }

    // https://developer.apple.com/documentation/cryptokit/hashfunction
    static func checksum(_ body: Data) -> Data {
        var hasher = SHA256()
        hasher.update(data: checksumLabel)
        hasher.update(data: body)
        return Data(hasher.finalize().prefix(checksumSize))
    }

    static func normalize(_ text: String) -> String {
        var out: [UInt8] = []
        for c in text.uppercased().utf8 {
            switch c {
            case UInt8(ascii: " "), UInt8(ascii: "-"), UInt8(ascii: "\n"), UInt8(ascii: "\t"), UInt8(ascii: "\r"):
                continue
            case UInt8(ascii: "0"): out.append(UInt8(ascii: "O"))
            case UInt8(ascii: "1"): out.append(UInt8(ascii: "I"))
            case UInt8(ascii: "8"): out.append(UInt8(ascii: "B"))
            default: out.append(c)
            }
        }
        return String(decoding: out, as: UTF8.self)
    }
}
