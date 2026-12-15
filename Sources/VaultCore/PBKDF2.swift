// PBKDF2-HMAC-SHA256 for passphrase stretching.
// Doc source (owner approved Dec 14, 2026, no developer.apple.com page exists):
// iOS SDK header CommonCrypto/CommonKeyDerivation.h, CCKeyDerivationPBKDF and CCCalibratePBKDF, API_AVAILABLE ios(5.0).
// The header says the password octets are used as given, so callers must normalize text first.
import Foundation
import CommonCrypto

public enum PBKDF2 {
    /// Rounds accepted when creating or reading a key slot. The cap stops a damaged slot from hanging the app.
    public static let roundsRange: ClosedRange<UInt32> = 1 ... 50_000_000
    /// Floor for new key slots. The app sets the real count by calibration (about 1 second).
    public static let minimumRoundsForNewSlot: UInt32 = 100_000

    static func sha256(password: Data, salt: Data, rounds: UInt32, length: Int = 32) throws -> Data {
        guard !password.isEmpty, !salt.isEmpty, roundsRange.contains(rounds), length > 0 else {
            throw VaultError.invalidArgument
        }
        var out = Data(count: length)
        let status = out.withUnsafeMutableBytes { outBuffer -> Int32 in
            password.withUnsafeBytes { passwordBuffer -> Int32 in
                salt.withUnsafeBytes { saltBuffer -> Int32 in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBuffer.bindMemory(to: CChar.self).baseAddress, passwordBuffer.count,
                        saltBuffer.bindMemory(to: UInt8.self).baseAddress, saltBuffer.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        rounds,
                        outBuffer.bindMemory(to: UInt8.self).baseAddress, length)
                }
            }
        }
        guard status == Int32(kCCSuccess) else {
            Bytes.wipe(&out)
            throw VaultError.pbkdfFailed
        }
        return out
    }

    /// Rounds that take about `milliseconds` on this device. Phase 0 found this undershoots
    /// on iPhone (1000 ms asked, about 690 ms measured), so the app should scale it up.
    public static func calibrate(milliseconds: UInt32, passwordLength: Int = 16) -> UInt32 {
        CCCalibratePBKDF(
            CCPBKDFAlgorithm(kCCPBKDF2), passwordLength, 16,
            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 32, milliseconds)
    }
}
