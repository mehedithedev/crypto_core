import XCTest
import CryptoKit
@testable import VaultCore

final class KeySlotTests: XCTestCase {
    let mdk = KeyHierarchy.newMasterKey()
    let device = P256.KeyAgreement.PrivateKey(compactRepresentable: true)
    let rounds: UInt32 = 100_000

    func testAllFactorCombinationsRoundTrip() throws {
        let recovery = RecoveryKey.generate()
        let secret = SymmetricKey(size: .bits256)
        let all = UnlockInputs(deviceKey: device, passphrase: "correct horse", recoveryKey: recovery, secret: secret)
        let combos: [[FactorKind]] = [
            [.deviceKey], [.deviceKey, .passphrase], [.secret, .deviceKey], [.deviceKey, .secret, .passphrase],
            [.recoveryKey], [.deviceKey, .recoveryKey], [.deviceKey, .passphrase, .recoveryKey, .secret],
        ]
        for factors in combos {
            let slot = try KeySlot.create(wrapping: mdk, factors: factors, inputs: all, passphraseRounds: rounds)
            XCTAssertEqual(slot.factors, factors.sorted { $0.rawValue < $1.rawValue })
            XCTAssertEqual(raw(try slot.unlock(all)), raw(mdk), "\(factors)")
            let reparsed = try KeySlot(serialized: slot.serialized)
            XCTAssertEqual(raw(try reparsed.unlock(all)), raw(mdk))
        }
    }

    func testWrongFactorsFail() throws {
        let slot = try KeySlot.create(wrapping: mdk, factors: [.deviceKey, .passphrase],
                                      inputs: UnlockInputs(deviceKey: device, passphrase: "correct horse"),
                                      passphraseRounds: rounds)
        let other = P256.KeyAgreement.PrivateKey(compactRepresentable: true)
        XCTAssertThrowsError(try slot.unlock(UnlockInputs(deviceKey: device, passphrase: "correct horsE"))) {
            XCTAssertEqual($0 as? VaultError, .authenticationFailed)
        }
        XCTAssertThrowsError(try slot.unlock(UnlockInputs(deviceKey: other, passphrase: "correct horse"))) {
            XCTAssertEqual($0 as? VaultError, .authenticationFailed)
        }
        XCTAssertThrowsError(try slot.unlock(UnlockInputs(deviceKey: device))) {
            XCTAssertEqual($0 as? VaultError, .missingFactor)
        }
        XCTAssertThrowsError(try slot.unlock(UnlockInputs(passphrase: "correct horse"))) {
            XCTAssertEqual($0 as? VaultError, .missingFactor)
        }
    }

    func testRecoverySlotWrongKeyFails() throws {
        let slot = try KeySlot.create(wrapping: mdk, factors: [.recoveryKey],
                                      inputs: UnlockInputs(recoveryKey: RecoveryKey.generate()))
        XCTAssertThrowsError(try slot.unlock(UnlockInputs(recoveryKey: RecoveryKey.generate())))
    }

    func testPassphraseUnicodeNormalized() throws {
        let composed = "caf\u{E9} au lait"
        let decomposed = "cafe\u{301} au lait"
        XCTAssertNotEqual(Array(composed.utf8), Array(decomposed.utf8))
        let slot = try KeySlot.create(wrapping: mdk, factors: [.deviceKey, .passphrase],
                                      inputs: UnlockInputs(deviceKey: device, passphrase: composed),
                                      passphraseRounds: rounds)
        XCTAssertEqual(raw(try slot.unlock(UnlockInputs(deviceKey: device, passphrase: decomposed))), raw(mdk))
    }

    func testCreateRejectsBadInput() {
        let both: [FactorKind] = [.deviceKey, .passphrase]
        XCTAssertThrowsError(try KeySlot.create(wrapping: mdk, factors: both,
                                                inputs: UnlockInputs(deviceKey: device, passphrase: "short"),
                                                passphraseRounds: rounds))
        XCTAssertThrowsError(try KeySlot.create(wrapping: mdk, factors: both,
                                                inputs: UnlockInputs(deviceKey: device, passphrase: "long enough"),
                                                passphraseRounds: 99_999), "below the round floor")
        XCTAssertThrowsError(try KeySlot.create(wrapping: mdk, factors: [.passphrase],
                                                inputs: UnlockInputs(passphrase: "long enough"),
                                                passphraseRounds: rounds), "passphrase without device key")
        XCTAssertThrowsError(try KeySlot.create(wrapping: mdk, factors: [.passphrase, .recoveryKey],
                                                inputs: UnlockInputs(passphrase: "long enough",
                                                                     recoveryKey: RecoveryKey.generate()),
                                                passphraseRounds: rounds), "passphrase without device key")
        XCTAssertThrowsError(try KeySlot.create(wrapping: mdk, factors: [], inputs: UnlockInputs()))
        XCTAssertThrowsError(try KeySlot.create(wrapping: mdk, factors: [.deviceKey, .deviceKey],
                                                inputs: UnlockInputs(deviceKey: device)))
        XCTAssertThrowsError(try KeySlot.create(wrapping: mdk, factors: [.secret],
                                                inputs: UnlockInputs(secret: SymmetricKey(size: .bits128))))
    }

    func testEveryByteTamperFails() throws {
        let inputs = UnlockInputs(deviceKey: device, passphrase: "correct horse")
        let slot = try KeySlot.create(wrapping: mdk, factors: [.deviceKey, .passphrase], inputs: inputs,
                                      passphraseRounds: rounds)
        let bytes = slot.serialized
        for i in 0 ..< bytes.count {
            var t = bytes
            t[i] ^= 0x01
            XCTAssertThrowsError(try KeySlot(serialized: t).unlock(inputs), "byte \(i)")
        }
        for length in 0 ..< bytes.count {
            XCTAssertThrowsError(try KeySlot(serialized: Data(bytes.prefix(length))), "length \(length)")
        }
    }

    func testFreshSaltEachTime() throws {
        let inputs = UnlockInputs(recoveryKey: RecoveryKey.generate())
        let a = try KeySlot.create(wrapping: mdk, factors: [.recoveryKey], inputs: inputs)
        let b = try KeySlot.create(wrapping: mdk, factors: [.recoveryKey], inputs: inputs)
        XCTAssertNotEqual(a.serialized, b.serialized)
    }

    func testDerivedKeysDiffer() throws {
        let keys = [raw(mdk), raw(KeyHierarchy.fileWrappingKey(mdk: mdk)), raw(KeyHierarchy.indexKey(mdk: mdk))]
        XCTAssertEqual(Set(keys).count, 3)
        let root = KeyHierarchy.exportRoot(recoveryKey: RecoveryKey.generate())
        let wrapped = try KeyHierarchy.wrapExportRoot(root, mdk: mdk)
        XCTAssertEqual(raw(try KeyHierarchy.unwrapExportRoot(wrapped, mdk: mdk)), raw(root))
        XCTAssertThrowsError(try KeyHierarchy.unwrapExportRoot(wrapped, mdk: KeyHierarchy.newMasterKey()))
    }
}
