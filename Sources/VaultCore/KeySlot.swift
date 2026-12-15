// Key slots: the master data key (MDK) wrapped under a KEK made from one or more factors.
// The app keeps one slot per way in (daily unlock, recovery key). Which factors go in
// which slot is app policy; this file only does the cryptography.
import Foundation
import CryptoKit

/// A P-256 key that can do key agreement. On the phone it is a Secure Enclave key;
/// in tests it is a software key.
public protocol AgreementKey {
    var publicKey: P256.KeyAgreement.PublicKey { get }
    func sharedSecretFromKeyAgreement(with publicKeyShare: P256.KeyAgreement.PublicKey) throws -> SharedSecret
}

// https://developer.apple.com/documentation/cryptokit/p256/keyagreement/privatekey
extension P256.KeyAgreement.PrivateKey: AgreementKey {}
// https://developer.apple.com/documentation/cryptokit/secureenclave/p256/keyagreement/privatekey
extension SecureEnclave.P256.KeyAgreement.PrivateKey: AgreementKey {}

public enum FactorKind: UInt8, CaseIterable, Sendable {
    /// Key agreement with a device key (Secure Enclave). Gives K_bio when the key needs Face ID.
    case deviceKey = 1
    /// Passphrase stretched with PBKDF2-SHA256 (K_pass).
    case passphrase = 2
    /// The 256-bit recovery key.
    case recoveryKey = 3
    /// A 256-bit secret from elsewhere: passkey PRF, security key, device secret (K_third).
    case secret = 4
}

/// What the caller has right now. A slot takes only the factors it was made with.
public struct UnlockInputs {
    public var deviceKey: AgreementKey?
    public var passphrase: String?
    public var recoveryKey: RecoveryKey?
    public var secret: SymmetricKey?

    public init(deviceKey: AgreementKey? = nil, passphrase: String? = nil,
                recoveryKey: RecoveryKey? = nil, secret: SymmetricKey? = nil) {
        self.deviceKey = deviceKey
        self.passphrase = passphrase
        self.recoveryKey = recoveryKey
        self.secret = secret
    }
}

public struct KeySlot {
    static let magic: [UInt8] = Array("VLTS".utf8)
    static let version: UInt16 = 1
    static let saltSize = 32
    static let passphraseSaltSize = 16
    public static let minimumPassphraseLength = 6
    private static let kekLabel = "vault.v1.kek"

    private enum Parameters {
        case device(peerPublicKey: Data)
        case passphrase(rounds: UInt32, salt: Data)
        case none
    }

    /// The bytes to store. Not secret, but authenticated: any change fails unlock.
    public let serialized: Data
    public let factors: [FactorKind]
    private let parameters: [Parameters]
    private let salt: Data
    private let aad: Data
    private let wrapped: Data

    /// Parses stored bytes. Does not unlock.
    public init(serialized input: Data) throws {
        let data = Data(input)
        var r = ByteReader(data)
        guard try r.bytes(4) == Data(Self.magic) else { throw VaultError.badFormat }
        guard try r.uint(UInt16.self) == Self.version else { throw VaultError.unsupportedVersion }
        let count = Int(try r.uint(UInt8.self))
        guard (1 ... FactorKind.allCases.count).contains(count), try r.uint(UInt8.self) == 0 else {
            throw VaultError.badFormat
        }
        let salt = try r.bytes(Self.saltSize)
        var factors: [FactorKind] = []
        var parameters: [Parameters] = []
        for _ in 0 ..< count {
            let raw = try r.uint(UInt8.self)
            // One of each kind, in ascending order, so the KEK input order is fixed.
            guard let kind = FactorKind(rawValue: raw), raw > (factors.last?.rawValue ?? 0) else {
                throw VaultError.badFormat
            }
            switch kind {
            case .deviceKey:
                parameters.append(.device(peerPublicKey: try r.bytes(64)))
            case .passphrase:
                let rounds = try r.uint(UInt32.self)
                guard PBKDF2.roundsRange.contains(rounds) else { throw VaultError.badFormat }
                parameters.append(.passphrase(rounds: rounds, salt: try r.bytes(Self.passphraseSaltSize)))
            case .recoveryKey, .secret:
                parameters.append(.none)
            }
            factors.append(kind)
        }
        let aadLength = r.consumed
        let wrapped = try r.bytes(KeyWrap.size)
        try r.expectEnd()
        self.serialized = data
        self.factors = factors
        self.parameters = parameters
        self.salt = salt
        self.aad = Data(data.prefix(aadLength))
        self.wrapped = wrapped
    }

    /// Wraps `mdk` under the given factors. Creating a device-key slot needs no Face ID:
    /// it uses a throwaway key on this side and only the device key's public half.
    // https://developer.apple.com/documentation/cryptokit/p256/keyagreement/privatekey
    // https://developer.apple.com/documentation/cryptokit/p256/keyagreement/publickey/rawrepresentation
    public static func create(wrapping mdk: SymmetricKey, factors: [FactorKind], inputs: UnlockInputs,
                              passphraseRounds: UInt32 = 0) throws -> KeySlot {
        let ordered = factors.sorted { $0.rawValue < $1.rawValue }
        guard !ordered.isEmpty, Set(ordered).count == ordered.count else { throw VaultError.invalidArgument }
        // KEY_DESIGN 3: a passphrase is always bound to a device key, so a copied vault
        // cannot be brute-forced off the phone.
        if ordered.contains(.passphrase) && !ordered.contains(.deviceKey) { throw VaultError.invalidArgument }
        let salt = try Bytes.random(saltSize)
        var w = ByteWriter()
        w.bytes(magic)
        w.uint(version)
        w.uint(UInt8(ordered.count))
        w.uint(UInt8(0))
        w.bytes(salt)
        var ikm = Data()
        defer { Bytes.wipe(&ikm) }
        for kind in ordered {
            w.uint(kind.rawValue)
            switch kind {
            case .deviceKey:
                guard let deviceKey = inputs.deviceKey else { throw VaultError.missingFactor }
                let ephemeral = P256.KeyAgreement.PrivateKey(compactRepresentable: true)
                let shared = try ephemeral.sharedSecretFromKeyAgreement(with: deviceKey.publicKey)
                w.bytes(ephemeral.publicKey.rawRepresentation)
                shared.withUnsafeBytes { ikm.append(contentsOf: $0) }
            case .passphrase:
                guard let passphrase = inputs.passphrase else { throw VaultError.missingFactor }
                guard passphrase.count >= minimumPassphraseLength,
                      PBKDF2.roundsRange.contains(passphraseRounds),
                      passphraseRounds >= PBKDF2.minimumRoundsForNewSlot else { throw VaultError.invalidArgument }
                let passSalt = try Bytes.random(passphraseSaltSize)
                w.uint(passphraseRounds)
                w.bytes(passSalt)
                var stretched = try stretch(passphrase, rounds: passphraseRounds, salt: passSalt)
                ikm.append(stretched)
                Bytes.wipe(&stretched)
            case .recoveryKey:
                guard let recovery = inputs.recoveryKey else { throw VaultError.missingFactor }
                recovery.key.withUnsafeBytes { ikm.append(contentsOf: $0) }
            case .secret:
                guard let secret = inputs.secret else { throw VaultError.missingFactor }
                guard secret.bitCount == 256 else { throw VaultError.invalidArgument }
                secret.withUnsafeBytes { ikm.append(contentsOf: $0) }
            }
        }
        let aad = w.data
        let kek = KDF.hkdf(SymmetricKey(data: ikm), salt: salt, label: kekLabel)
        let wrapped = try KeyWrap.wrap(mdk, with: kek, aad: aad)
        return try KeySlot(serialized: aad + wrapped)
    }

    /// Returns the MDK. Wrong factors give `authenticationFailed`. Secure Enclave errors
    /// (Face ID cancelled, key invalidated) pass through unchanged so the app can tell them apart.
    // https://developer.apple.com/documentation/cryptokit/p256/keyagreement/publickey/init(rawrepresentation:)
    public func unlock(_ inputs: UnlockInputs) throws -> SymmetricKey {
        var ikm = Data()
        defer { Bytes.wipe(&ikm) }
        for (kind, parameter) in zip(factors, parameters) {
            switch (kind, parameter) {
            case (.deviceKey, .device(let peer)):
                guard let deviceKey = inputs.deviceKey else { throw VaultError.missingFactor }
                guard let peerKey = try? P256.KeyAgreement.PublicKey(rawRepresentation: peer) else {
                    throw VaultError.badFormat
                }
                let shared = try deviceKey.sharedSecretFromKeyAgreement(with: peerKey)
                shared.withUnsafeBytes { ikm.append(contentsOf: $0) }
            case (.passphrase, .passphrase(let rounds, let passSalt)):
                guard let passphrase = inputs.passphrase else { throw VaultError.missingFactor }
                guard !passphrase.isEmpty else { throw VaultError.authenticationFailed }
                var stretched = try Self.stretch(passphrase, rounds: rounds, salt: passSalt)
                ikm.append(stretched)
                Bytes.wipe(&stretched)
            case (.recoveryKey, _):
                guard let recovery = inputs.recoveryKey else { throw VaultError.missingFactor }
                recovery.key.withUnsafeBytes { ikm.append(contentsOf: $0) }
            case (.secret, _):
                guard let secret = inputs.secret else { throw VaultError.missingFactor }
                guard secret.bitCount == 256 else { throw VaultError.authenticationFailed }
                secret.withUnsafeBytes { ikm.append(contentsOf: $0) }
            default:
                throw VaultError.badFormat
            }
        }
        let kek = KDF.hkdf(SymmetricKey(data: ikm), salt: salt, label: Self.kekLabel)
        return try KeyWrap.unwrap(wrapped, with: kek, aad: aad)
    }

    /// Unicode NFC first, so the same text typed two ways gives the same key.
    // https://developer.apple.com/documentation/foundation/nsstring/precomposedstringwithcanonicalmapping
    private static func stretch(_ passphrase: String, rounds: UInt32, salt: Data) throws -> Data {
        var password = Data(passphrase.precomposedStringWithCanonicalMapping.utf8)
        defer { Bytes.wipe(&password) }
        return try PBKDF2.sha256(password: password, salt: salt, rounds: rounds)
    }
}
