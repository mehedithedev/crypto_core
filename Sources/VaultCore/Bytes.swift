// Byte helpers: errors, random bytes, wiping, big-endian reading and writing.
import Foundation
import Security

/// Every failure in VaultCore. Wrong keys and tampered data both give `authenticationFailed`.
public enum VaultError: Error, Equatable, Sendable {
    /// Not this format, or the structure is damaged.
    case badFormat
    /// A newer format version than this code knows.
    case unsupportedVersion
    /// Wrong key, or the data was changed.
    case authenticationFailed
    /// A key slot needs a factor the caller did not give.
    case missingFactor
    /// The recovery key text has a typo or is not a recovery key.
    case invalidRecoveryKey
    /// The caller passed a value outside the allowed range.
    case invalidArgument
    /// The data is larger than the caller allowed.
    case tooLarge
    /// The system random generator failed.
    case randomFailed
    /// PBKDF2 returned an error.
    case pbkdfFailed
    /// Reading or writing a file failed.
    case io
}

enum Bytes {
    // https://developer.apple.com/documentation/security/secrandomcopybytes(_:_:_:)
    // https://developer.apple.com/documentation/security/ksecrandomdefault
    // https://developer.apple.com/documentation/security/errsecsuccess
    static func random(_ count: Int) throws -> Data {
        guard count > 0 else { throw VaultError.invalidArgument }
        var out = Data(count: count)
        let status = out.withUnsafeMutableBytes { buffer -> Int32 in
            guard let base = buffer.baseAddress else { return -1 }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        guard status == errSecSuccess else { throw VaultError.randomFailed }
        return out
    }

    /// Overwrites the buffer with zeros. Only reaches this copy: Swift may have made others.
    // https://developer.apple.com/documentation/foundation/data/resetbytes(in:)
    static func wipe(_ data: inout Data) {
        data.resetBytes(in: data.startIndex ..< data.endIndex)
    }

    /// Compares without stopping at the first difference.
    static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) { diff |= x ^ y }
        return diff == 0
    }

    static func bigEndian<T: FixedWidthInteger>(_ value: T) -> Data {
        var w = ByteWriter()
        w.uint(value)
        return w.data
    }
}

struct ByteWriter {
    private(set) var data = Data()

    mutating func uint<T: FixedWidthInteger>(_ value: T) {
        for i in (0 ..< MemoryLayout<T>.size).reversed() {
            data.append(UInt8(truncatingIfNeeded: value >> (i * 8)))
        }
    }

    mutating func bytes(_ d: Data) { data.append(d) }
    mutating func bytes(_ d: [UInt8]) { data.append(contentsOf: d) }
}

/// Bounds-checked reader. Every out-of-range read throws `badFormat`, never traps.
struct ByteReader {
    private let data: Data
    private var offset: Int

    init(_ data: Data) {
        self.data = data
        self.offset = data.startIndex
    }

    var remaining: Int { data.endIndex - offset }
    var consumed: Int { offset - data.startIndex }

    mutating func bytes(_ n: Int) throws -> Data {
        guard n >= 0, n <= remaining else { throw VaultError.badFormat }
        let out = Data(data[offset ..< offset + n])
        offset += n
        return out
    }

    mutating func uint<T: FixedWidthInteger & UnsignedInteger>(_ type: T.Type = T.self) throws -> T {
        try bytes(MemoryLayout<T>.size).reduce(T(0)) { ($0 << 8) | T($1) }
    }

    func expectEnd() throws {
        guard remaining == 0 else { throw VaultError.badFormat }
    }
}
