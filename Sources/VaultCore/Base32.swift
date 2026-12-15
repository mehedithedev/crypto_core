// RFC 4648 Base32 (alphabet A-Z and 2-7). Plain Swift, no Apple API.
import Foundation

enum Base32 {
    static let alphabet: [UInt8] = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)
    private static let pad = UInt8(ascii: "=")

    static func encode(_ data: Data, padding: Bool = true) -> String {
        var out: [UInt8] = []
        var buffer: UInt32 = 0
        var bits = 0
        for byte in data {
            buffer = (buffer << 8) | UInt32(byte)
            bits += 8
            while bits >= 5 {
                out.append(alphabet[Int((buffer >> UInt32(bits - 5)) & 31)])
                bits -= 5
            }
        }
        if bits > 0 { out.append(alphabet[Int((buffer << UInt32(5 - bits)) & 31)]) }
        if padding { while out.count % 8 != 0 { out.append(pad) } }
        return String(decoding: out, as: UTF8.self)
    }

    /// Strict: only uppercase alphabet letters, optional trailing padding, no stray bits.
    static func decode(_ text: String) throws -> Data {
        var chars = Array(text.utf8)
        while chars.last == pad { chars.removeLast() }
        var out = Data()
        var buffer: UInt32 = 0
        var bits = 0
        for c in chars {
            guard let v = value(c) else { throw VaultError.badFormat }
            buffer = (buffer << 5) | UInt32(v)
            bits += 5
            if bits >= 8 {
                out.append(UInt8(truncatingIfNeeded: buffer >> UInt32(bits - 8)))
                bits -= 8
            }
        }
        guard bits < 5, buffer & ((1 << UInt32(bits)) - 1) == 0 else { throw VaultError.badFormat }
        return out
    }

    private static func value(_ c: UInt8) -> UInt8? {
        switch c {
        case UInt8(ascii: "A") ... UInt8(ascii: "Z"): return c - UInt8(ascii: "A")
        case UInt8(ascii: "2") ... UInt8(ascii: "7"): return c - UInt8(ascii: "2") + 26
        default: return nil
        }
    }
}
