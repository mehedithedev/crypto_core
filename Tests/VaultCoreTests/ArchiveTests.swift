import XCTest
import CryptoKit
@testable import VaultCore

final class ArchiveTests: XCTestCase {
    let recovery = RecoveryKey.generate()
    let mdk = KeyHierarchy.newMasterKey()

    private func makeArchive(_ contents: [Data], chunk: Int = 16) throws -> (archive: Data, ids: [Data]) {
        let wrapKey = KeyHierarchy.fileWrappingKey(mdk: mdk)
        let sink = DataSink()
        let writer = try ArchiveWriter(sink: sink, exportRoot: KeyHierarchy.exportRoot(recoveryKey: recovery),
                                       chunkSize: chunk)
        var ids: [Data] = []
        for content in contents {
            let vaultFile = try encryptFile(content, key: wrapKey, chunk: chunk)
            let reader = try EncryptedFileReader(source: DataSource(vaultFile), wrappingKey: wrapKey)
            try writer.addEntry(copying: reader)
            ids.append(reader.fileID)
        }
        try writer.finish()
        return (sink.data, ids)
    }

    private func open(_ archive: Data, recovery key: RecoveryKey? = nil) throws -> ArchiveReader {
        try ArchiveReader(source: DataSource(archive),
                          exportRoot: KeyHierarchy.exportRoot(recoveryKey: key ?? recovery))
    }

    func testRoundTripAndVerify() throws {
        let contents = [sample(0), sample(1), sample(16), sample(100), sample(1000)]
        let (archive, ids) = try makeArchive(contents)
        let reader = try open(archive)
        XCTAssertEqual(reader.entries.map(\.id), ids)
        XCTAssertNoThrow(try reader.verify())
        for (i, content) in contents.enumerated() {
            var out = Data()
            try reader.readEntry(i) { out.append($0) }
            XCTAssertEqual(out, content)
            XCTAssertEqual(reader.entries[i].sha256, Data(SHA256.hash(data: content)))
        }
    }

    func testRestoreWithRetypedRecoveryKey() throws {
        let (archive, _) = try makeArchive([sample(50)])
        let typed = try RecoveryKey(parsing: recovery.displayString.lowercased())
        XCTAssertNoThrow(try open(archive, recovery: typed).verify())
    }

    func testDataEntryAndEmptyArchive() throws {
        let sink = DataSink()
        let w = try ArchiveWriter(sink: sink, exportRoot: KeyHierarchy.exportRoot(recoveryKey: recovery))
        try w.finish()
        XCTAssertEqual(try open(sink.data).entries.count, 0)

        let sink2 = DataSink()
        let w2 = try ArchiveWriter(sink: sink2, exportRoot: KeyHierarchy.exportRoot(recoveryKey: recovery))
        let id = Data(repeating: 9, count: 16)
        try w2.addEntry(id: id, data: sample(300))
        XCTAssertThrowsError(try w2.addEntry(id: id, data: sample(1)), "duplicate id")
        try w2.finish()
        var out = Data()
        try open(sink2.data).readEntry(0) { out.append($0) }
        XCTAssertEqual(out, sample(300))
    }

    func testWrongLengthEntryRejected() throws {
        let w = try ArchiveWriter(sink: DataSink(), exportRoot: KeyHierarchy.exportRoot(recoveryKey: recovery))
        XCTAssertThrowsError(try w.addEntry(id: Data(repeating: 1, count: 16), plaintextLength: 10) { try $0(sample(9)) })
    }

    func testWrongRecoveryKeyFails() throws {
        let (archive, _) = try makeArchive([sample(20)])
        XCTAssertThrowsError(try open(archive, recovery: RecoveryKey.generate()))
    }

    func testVaultKeyAloneCannotOpen() throws {
        let (archive, _) = try makeArchive([sample(20)])
        XCTAssertThrowsError(try ArchiveReader(source: DataSource(archive), exportRoot: mdk))
        XCTAssertThrowsError(try ArchiveReader(source: DataSource(archive),
                                               exportRoot: KeyHierarchy.fileWrappingKey(mdk: mdk)))
    }

    func testEveryByteTamperFails() throws {
        let (archive, _) = try makeArchive([sample(20), sample(5)])
        for i in 0 ..< archive.count {
            var t = archive
            t[i] ^= 0x01
            XCTAssertThrowsError(try open(t).verify(), "byte \(i)")
        }
    }

    func testEveryTruncationFails() throws {
        let (archive, _) = try makeArchive([sample(20), sample(5)])
        for length in 0 ..< archive.count {
            XCTAssertThrowsError(try open(Data(archive.prefix(length))).verify(), "length \(length)")
        }
        XCTAssertThrowsError(try open(archive + Data([0])))
    }

    /// Splits an archive into header, entry blocks (length prefix included) and the manifest block.
    private func blocks(_ archive: Data) throws -> (header: Data, entries: [Data], manifest: Data) {
        var parts: [Data] = []
        var offset = 56
        while offset < archive.count {
            var r = ByteReader(Data(archive[offset ..< offset + 8]))
            let length = Int(try r.uint(UInt64.self))
            let chunks = max(1, (length + 15) / 16)
            let end = offset + 8 + 88 + length + chunks * 28
            parts.append(Data(archive[offset ..< end]))
            offset = end
        }
        return (Data(archive.prefix(56)), Array(parts.dropLast()), parts.last!)
    }

    func testReorderDropAndSwapEntriesFail() throws {
        let (archive, _) = try makeArchive([sample(20), sample(21), sample(22)])
        let (h, e, m) = try blocks(archive)
        XCTAssertEqual(h + e[0] + e[1] + e[2] + m, archive)
        XCTAssertThrowsError(try open(h + e[1] + e[0] + e[2] + m).verify(), "reorder")
        XCTAssertThrowsError(try open(h + e[0] + e[2] + m).verify(), "drop")
        XCTAssertThrowsError(try open(h + e[0] + e[1] + e[2]).verify(), "manifest dropped")
        XCTAssertThrowsError(try open(h + e[0] + e[0] + e[2] + m).verify(), "duplicate")

        let (other, _) = try makeArchive([sample(20), sample(21), sample(22)])
        let (_, e2, _) = try blocks(other)
        XCTAssertThrowsError(try open(h + e2[0] + e[1] + e[2] + m).verify(), "entry from another archive")
    }
}
