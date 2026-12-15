// Mutation fuzzing of every parser. Runs 2 seconds by default.
// Long run: VAULT_FUZZ_SECONDS=180 swift test --filter FuzzTests
// Property: no crash, and anything that still opens gives exactly the original content.
import XCTest
import CryptoKit
@testable import VaultCore

final class FuzzTests: XCTestCase {
    var seconds: Double { Double(ProcessInfo.processInfo.environment["VAULT_FUZZ_SECONDS"] ?? "") ?? 2 }

    private func mutate(_ input: Data, _ rng: inout SystemRandomNumberGenerator) -> Data {
        var d = input
        switch Int.random(in: 0 ..< 7, using: &rng) {
        case 0, 1:
            for _ in 0 ..< Int.random(in: 1 ... 4, using: &rng) where !d.isEmpty {
                d[Int.random(in: 0 ..< d.count, using: &rng)] ^= UInt8.random(in: 1 ... 255, using: &rng)
            }
        case 2:
            d = Data(d.prefix(Int.random(in: 0 ... d.count, using: &rng)))
        case 3:
            let at = Int.random(in: 0 ... d.count, using: &rng)
            d.insert(contentsOf: (0 ..< Int.random(in: 1 ... 64, using: &rng)).map { _ in UInt8.random(in: 0 ... 255, using: &rng) }, at: at)
        case 4 where !d.isEmpty:
            let a = Int.random(in: 0 ..< d.count, using: &rng)
            let b = Int.random(in: a ..< min(d.count, a + 128), using: &rng)
            d.insert(contentsOf: d[a ... b], at: Int.random(in: 0 ... d.count, using: &rng))
        case 5 where !d.isEmpty:
            let a = Int.random(in: 0 ..< d.count, using: &rng)
            d.removeSubrange(a ..< min(d.count, a + Int.random(in: 1 ... 64, using: &rng)))
        default:
            d = Data((0 ..< Int.random(in: 0 ... 400, using: &rng)).map { _ in UInt8.random(in: 0 ... 255, using: &rng) })
        }
        return d
    }

    func testFuzzAllParsers() throws {
        var rng = SystemRandomNumberGenerator()
        let fileKey = SymmetricKey(size: .bits256)
        let filePlain = sample(70)
        let file = try encryptFile(filePlain, key: fileKey)

        let mdk = KeyHierarchy.newMasterKey()
        let device = P256.KeyAgreement.PrivateKey(compactRepresentable: true)
        let secret = SymmetricKey(size: .bits256)
        let inputs = UnlockInputs(deviceKey: device, secret: secret)
        let slot = try KeySlot.create(wrapping: mdk, factors: [.deviceKey, .secret], inputs: inputs).serialized
        let passSlot = try KeySlot.create(wrapping: mdk, factors: [.deviceKey, .passphrase],
                                          inputs: UnlockInputs(deviceKey: device, passphrase: "fuzzing!"),
                                          passphraseRounds: 100_000).serialized

        let recovery = RecoveryKey.generate()
        let root = KeyHierarchy.exportRoot(recoveryKey: recovery)
        let sink = DataSink()
        let writer = try ArchiveWriter(sink: sink, exportRoot: root, chunkSize: 16)
        try writer.addEntry(id: Data(repeating: 1, count: 16), data: sample(30))
        try writer.addEntry(id: Data(repeating: 2, count: 16), data: sample(3))
        try writer.finish()
        let archive = sink.data
        let recoveryText = Data(recovery.displayString.utf8)

        let deadline = Date().addingTimeInterval(seconds)
        var iterations = 0
        while Date() < deadline {
            let f = mutate(file, &rng)
            if let out = try? decryptFile(f, key: fileKey) { XCTAssertEqual(out, filePlain) }

            let s = mutate(slot, &rng)
            if let parsed = try? KeySlot(serialized: s), let key = try? parsed.unlock(inputs) {
                XCTAssertEqual(raw(key), raw(mdk))
            }
            // Passphrase slots: parse only, since a mutated round count can be slow on purpose.
            _ = try? KeySlot(serialized: mutate(passSlot, &rng))

            let a = mutate(archive, &rng)
            if let reader = try? ArchiveReader(source: DataSource(a), exportRoot: root), (try? reader.verify()) != nil {
                XCTAssertEqual(reader.entries.map(\.plaintextLength), [30, 3])
            }

            let t = String(decoding: mutate(recoveryText, &rng), as: UTF8.self)
            if let parsed = try? RecoveryKey(parsing: t) { XCTAssertEqual(raw(parsed.key), raw(recovery.key)) }
            _ = try? Base32.decode(t)
            iterations += 1
        }
        XCTAssertGreaterThan(iterations, 0)
        print("FuzzTests: \(iterations) iterations in \(seconds) s")
    }
}
