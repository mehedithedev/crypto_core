// Keys under the master data key (MDK), and the export root under the recovery key.
//
//   MDK (random, 256 bits, only ever stored wrapped in key slots)
//     -> file wrapping key  (HKDF "vault.v1.file-wrap")  wraps each file's own random key
//     -> index key          (HKDF "vault.v1.index")      wraps the index file key
//     -> export-root wrap   (HKDF "vault.v1.export-root-wrap") stores the export root
//   Recovery key
//     -> export root        (HKDF "vault.v1.export-root") -> one key per archive
import Foundation
import CryptoKit

public enum KeyHierarchy {
    // https://developer.apple.com/documentation/cryptokit/symmetrickey/init(size:)
    // https://developer.apple.com/documentation/cryptokit/symmetrickeysize/bits256
    public static func newMasterKey() -> SymmetricKey {
        SymmetricKey(size: .bits256)
    }

    public static func fileWrappingKey(mdk: SymmetricKey) -> SymmetricKey {
        KDF.hkdf(mdk, label: "vault.v1.file-wrap")
    }

    public static func indexKey(mdk: SymmetricKey) -> SymmetricKey {
        KDF.hkdf(mdk, label: "vault.v1.index")
    }

    /// Root of all export keys. Comes from the recovery key only, so a backup opens on a
    /// new phone with just the recovery key, and never with the vault key alone.
    public static func exportRoot(recoveryKey: RecoveryKey) -> SymmetricKey {
        KDF.hkdf(recoveryKey.key, label: "vault.v1.export-root")
    }

    /// The app keeps the export root wrapped under the MDK, so it can export while unlocked
    /// without keeping the recovery key itself.
    public static func wrapExportRoot(_ root: SymmetricKey, mdk: SymmetricKey) throws -> Data {
        try KeyWrap.wrap(root, with: KDF.hkdf(mdk, label: "vault.v1.export-root-wrap"),
                         aad: Data("vault.v1.export-root".utf8))
    }

    public static func unwrapExportRoot(_ wrapped: Data, mdk: SymmetricKey) throws -> SymmetricKey {
        try KeyWrap.unwrap(wrapped, with: KDF.hkdf(mdk, label: "vault.v1.export-root-wrap"),
                           aad: Data("vault.v1.export-root".utf8))
    }
}
