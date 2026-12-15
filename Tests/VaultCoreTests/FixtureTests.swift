// Format v1 frozen. These bytes were made once by this code (Dec 15, 2026) with fixed keys.
// If a test here fails, a change broke reading of existing vaults: fix the code, not the fixture.
import XCTest
import CryptoKit
@testable import VaultCore

final class FixtureTests: XCTestCase {
    func testFileFormatV1() throws {
        let file = hex("564c5446000101000000001022222222222222222222222222222222f6f35e783485866c5fda1eb525c4a7797fdd15a025175d6e318ff73737d534185784ecd8aaf8d4fa7a825640eb773bc8361bc3ca930ce642535423715dc1b281e2961c454850fa85048cb07fc9a96365dc8d8f8154dd512af0d4b6540c4a2994c331af428698836e865dfe453b53679261e5da4586cf4b83482e333459c15d63b0d31d8c92e85a3a6397ba")
        let wrap = SymmetricKey(data: Data(repeating: 0x11, count: 32))
        let reader = try EncryptedFileReader(source: DataSource(file), wrappingKey: wrap, expectedKind: .media)
        XCTAssertEqual(reader.fileID, Data(repeating: 0x22, count: 16))
        XCTAssertEqual(reader.chunkSize, 16)
        XCTAssertEqual(try reader.readAll(limit: 100), Data("vault format v1 fixture".utf8))
    }

    func testKeySlotV1() throws {
        let slot = try KeySlot(serialized: hex("564c54530001010004600fee9b82c4f3f1fb94de2aa4a77ee94a072bb00a4250ba87566769da213803e2e24e405043f3c5090abb7372668347359349fc0c6084f55fca631c83d57cbbd06b28d7380690e164a290654909037d3e5c3b96b33d289589e56ede"))
        let recovery = try RecoveryKey(parsing: "GMZT-GMZT-GMZT-GMZT-GMZT-GMZT-GMZT-GMZT-GMZT-GMZT-GMZT-GMZT-GMZ6-SYWP")
        XCTAssertEqual(raw(recovery.key), Data(repeating: 0x33, count: 32))
        XCTAssertEqual(slot.factors, [.recoveryKey])
        XCTAssertEqual(raw(try slot.unlock(UnlockInputs(recoveryKey: recovery))), Data(repeating: 0x44, count: 32))
    }
}
