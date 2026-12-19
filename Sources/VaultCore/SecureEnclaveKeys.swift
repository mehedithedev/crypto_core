// The Face ID bound Secure Enclave key (K_bio). Never leaves the chip.
// Not run by the unit tests (they use software keys); proven on the phone in Phase 0 spike 1.
import Foundation
import CryptoKit
import LocalAuthentication
import Security

public enum SecureEnclaveKeys {
    // https://developer.apple.com/documentation/cryptokit/secureenclave/isavailable
    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    /// Current biometric set only, this device only, no passcode fallback.
    /// Adding or removing a face or finger makes the key unusable (Phase 0 spike 2).
    // https://developer.apple.com/documentation/security/secaccesscontrolcreatewithflags(_:_:_:_:)
    // https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlockedthisdeviceonly
    // https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/privatekeyusage
    // https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset
    // https://developer.apple.com/documentation/cryptokit/secureenclave/p256/keyagreement/privatekey/init(compactrepresentable:accesscontrol:authenticationcontext:)
    public static func makeBiometricKey(
        authenticationContext: LAContext? = nil
    ) throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &error
        ) else {
            if let error { throw error.takeRetainedValue() }
            throw VaultError.invalidArgument
        }
        return try SecureEnclave.P256.KeyAgreement.PrivateKey(
            compactRepresentable: true, accessControl: access, authenticationContext: authenticationContext)
    }

    /// This device only, no biometric. Used only together with the passphrase, so a level 3 owner
    /// can re-enroll after adding a new face (owner decision Dec 18, 2026). It still never leaves
    /// this phone's Secure Enclave, so a copied vault cannot be attacked off the phone.
    // https://developer.apple.com/documentation/security/secaccesscontrolcreatewithflags(_:_:_:_:)
    // https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlockedthisdeviceonly
    // https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/privatekeyusage
    // https://developer.apple.com/documentation/cryptokit/secureenclave/p256/keyagreement/privatekey/init(compactrepresentable:accesscontrol:authenticationcontext:)
    public static func makeDeviceOnlyKey() throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage],
            &error
        ) else {
            if let error { throw error.takeRetainedValue() }
            throw VaultError.invalidArgument
        }
        return try SecureEnclave.P256.KeyAgreement.PrivateKey(
            compactRepresentable: true, accessControl: access, authenticationContext: nil)
    }

    /// `dataRepresentation` is an opaque handle that only this phone's Secure Enclave can use.
    // https://developer.apple.com/documentation/cryptokit/secureenclave/p256/keyagreement/privatekey/init(datarepresentation:authenticationcontext:)
    public static func loadKey(
        dataRepresentation: Data, authenticationContext: LAContext?
    ) throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
        try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: dataRepresentation, authenticationContext: authenticationContext)
    }
}
