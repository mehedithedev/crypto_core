// The three primitives everything else uses: AES-256-GCM, key wrap, HKDF-SHA256.
import Foundation
import CryptoKit

enum GCM {
    static let nonceSize = 12
    static let tagSize = 16
    static let overhead = nonceSize + tagSize

    /// Output layout: nonce (12) then ciphertext then tag (16). The nonce is random per call.
    /// The layout is pinned by the GCM test case 16 vector test.
    // https://developer.apple.com/documentation/cryptokit/aes/gcm/seal(_:using:nonce:authenticating:)
    // https://developer.apple.com/documentation/cryptokit/aes/gcm/sealedbox
    static func seal<P: DataProtocol>(_ plaintext: P, key: SymmetricKey, aad: Data) throws -> Data {
        let box = try AES.GCM.seal(plaintext, using: key, authenticating: aad)
        var out = Data(capacity: overhead + box.ciphertext.count)
        out.append(contentsOf: box.nonce)
        out.append(box.ciphertext)
        out.append(box.tag)
        return out
    }

    /// Any failure (short input, wrong key, changed byte) is `authenticationFailed`.
    // https://developer.apple.com/documentation/cryptokit/aes/gcm/nonce/init(data:)
    // https://developer.apple.com/documentation/cryptokit/aes/gcm/sealedbox/init(nonce:ciphertext:tag:)
    // https://developer.apple.com/documentation/cryptokit/aes/gcm/open(_:using:authenticating:)
    static func open(_ sealed: Data, key: SymmetricKey, aad: Data) throws -> Data {
        guard sealed.count >= overhead else { throw VaultError.authenticationFailed }
        let s = sealed.startIndex
        let e = sealed.endIndex
        do {
            let nonce = try AES.GCM.Nonce(data: sealed[s ..< s + nonceSize])
            let box = try AES.GCM.SealedBox(
                nonce: nonce,
                ciphertext: sealed[(s + nonceSize) ..< (e - tagSize)],
                tag: sealed[(e - tagSize) ..< e])
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw VaultError.authenticationFailed
        }
    }
}

/// Wraps a 256-bit key with AES-GCM. The context goes in as authenticated data,
/// so a wrapped key only opens in the place it was made for.
enum KeyWrap {
    static let size = GCM.overhead + 32

    // https://developer.apple.com/documentation/cryptokit/symmetrickey/bitcount
    // https://developer.apple.com/documentation/foundation/contiguousbytes/withunsafebytes(_:)
    static func wrap(_ key: SymmetricKey, with kek: SymmetricKey, aad: Data) throws -> Data {
        guard key.bitCount == 256 else { throw VaultError.invalidArgument }
        var raw = key.withUnsafeBytes { Data($0) }
        defer { Bytes.wipe(&raw) }
        return try GCM.seal(raw, key: kek, aad: aad)
    }

    // https://developer.apple.com/documentation/cryptokit/symmetrickey/init(data:)
    static func unwrap(_ blob: Data, with kek: SymmetricKey, aad: Data) throws -> SymmetricKey {
        guard blob.count == size else { throw VaultError.badFormat }
        var raw = try GCM.open(blob, key: kek, aad: aad)
        defer { Bytes.wipe(&raw) }
        guard raw.count == 32 else { throw VaultError.authenticationFailed }
        return SymmetricKey(data: raw)
    }
}

enum KDF {
    // https://developer.apple.com/documentation/cryptokit/hkdf/derivekey(inputkeymaterial:salt:info:outputbytecount:)
    static func hkdf(_ ikm: SymmetricKey, salt: Data = Data(), info: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: salt, info: info, outputByteCount: 32)
    }

    static func hkdf(_ ikm: SymmetricKey, salt: Data = Data(), label: String) -> SymmetricKey {
        hkdf(ikm, salt: salt, info: Data(label.utf8))
    }
}
