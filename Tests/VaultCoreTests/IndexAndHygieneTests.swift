import XCTest
import CryptoKit
@testable import VaultCore

final class IndexTests: XCTestCase {
    let mdk = KeyHierarchy.newMasterKey()

    func testSealOpen() throws {
        for n in [0, 10, (1 << 20) + 3] {
            let sealed = try EncryptedIndex.seal(sample(n), mdk: mdk)
            XCTAssertEqual(try EncryptedIndex.open(sealed, mdk: mdk), sample(n))
        }
    }

    func testWrongKeyAndWrongKindFail() throws {
        let sealed = try EncryptedIndex.seal(sample(100), mdk: mdk)
        XCTAssertThrowsError(try EncryptedIndex.open(sealed, mdk: KeyHierarchy.newMasterKey()))
        let media = try encryptFile(sample(100), key: KeyHierarchy.indexKey(mdk: mdk), kind: .media)
        XCTAssertThrowsError(try EncryptedIndex.open(media, mdk: mdk))
    }

    func testIndexKeyIsNotFileKey() throws {
        let sealed = try EncryptedIndex.seal(sample(100), mdk: mdk)
        XCTAssertThrowsError(try decryptFile(sealed, key: KeyHierarchy.fileWrappingKey(mdk: mdk)))
    }

    func testSaveLoad() throws {
        let url = tempURL("index")
        defer { try? FileManager.default.removeItem(at: url) }
        try EncryptedIndex.save(sample(5000), mdk: mdk, to: url)
        try EncryptedIndex.save(sample(6000), mdk: mdk, to: url)
        XCTAssertEqual(try EncryptedIndex.load(from: url, mdk: mdk), sample(6000))
    }
}

final class HygieneTests: XCTestCase {
    func testWipeZeroes() {
        var d = sample(64)
        Bytes.wipe(&d)
        XCTAssertEqual(d, Data(count: 64))
        var slice = sample(64)[10 ..< 20]
        Bytes.wipe(&slice)
        XCTAssertEqual(Array(slice), [UInt8](repeating: 0, count: 10))
    }

    func testRecoveryKeyNeverPrinted() {
        let key = RecoveryKey.generate()
        let groups = key.groups
        var dumped = ""
        dump(key, to: &dumped)
        let texts = ["\(key)", String(describing: key), String(reflecting: key), dumped, "\([key])", "\(Optional(key) as Any)"]
        for text in texts {
            for g in groups { XCTAssertFalse(text.contains(g), "group shown in: \(text)") }
        }
        var inputs = ""
        dump(UnlockInputs(recoveryKey: key), to: &inputs)
        for g in groups { XCTAssertFalse(inputs.contains(g)) }
    }

    func testConstantTimeEqual() {
        XCTAssertTrue(Bytes.constantTimeEqual(sample(10), sample(10)))
        XCTAssertFalse(Bytes.constantTimeEqual(sample(10), sample(11)))
        var other = sample(10)
        other[9] ^= 1
        XCTAssertFalse(Bytes.constantTimeEqual(sample(10), other))
    }

    func testRandomBytesDiffer() throws {
        XCTAssertNotEqual(try Bytes.random(32), try Bytes.random(32))
        XCTAssertThrowsError(try Bytes.random(0))
    }
}
