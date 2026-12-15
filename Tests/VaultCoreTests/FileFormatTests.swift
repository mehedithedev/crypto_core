import XCTest
import CryptoKit
@testable import VaultCore

final class FileFormatTests: XCTestCase {
    let key = SymmetricKey(size: .bits256)
    /// 16-byte chunks: stride 44 bytes after an 88-byte header.
    let stride = 16 + 28

    func testRoundTripSizes() throws {
        for n in [0, 1, 15, 16, 17, 31, 32, 33, 48, 100, 1000] {
            let c = try encryptFile(sample(n), key: key)
            let chunks = max(1, (n + 15) / 16)
            XCTAssertEqual(c.count, 88 + n + 28 * chunks, "size for \(n)")
            XCTAssertEqual(try decryptFile(c, key: key), sample(n), "round trip \(n)")
            let r = try EncryptedFileReader(source: DataSource(c), wrappingKey: key)
            XCTAssertEqual(r.plaintextLength, Int64(n))
            XCTAssertEqual(r.chunkCount, Int64(chunks))
        }
    }

    func testDefaultChunkRoundTrip() throws {
        let p = sample(3 * (1 << 20) + 5)
        let sink = DataSink()
        let w = try EncryptedFileWriter(sink: sink, wrappingKey: key, kind: .media)
        try w.append(p)
        try w.finish()
        let r = try EncryptedFileReader(source: DataSource(sink.data), wrappingKey: key)
        XCTAssertEqual(r.chunkCount, 4)
        XCTAssertEqual(try r.readAll(limit: p.count), p)
    }

    func testStreamingAppendMatchesOneShot() throws {
        let p = sample(1000)
        let sink = DataSink()
        let w = try EncryptedFileWriter(sink: sink, wrappingKey: key, kind: .media, chunkSize: 64)
        var i = 0
        var step = 1
        while i < p.count {
            let end = min(p.count, i + step)
            try w.append(p[i ..< end])
            i = end
            step = step * 3 % 97 + 1
        }
        try w.finish()
        XCTAssertEqual(try decryptFile(sink.data, key: key), p)
        XCTAssertThrowsError(try w.append(Data([1])), "append after finish")
        XCTAssertThrowsError(try w.finish(), "finish twice")
    }

    func testRandomAccessRead() throws {
        let p = sample(500)
        let r = try EncryptedFileReader(source: DataSource(try encryptFile(p, key: key, chunk: 32)), wrappingKey: key)
        for offset in [0, 1, 31, 32, 33, 100, 499, 500] {
            for length in [0, 1, 31, 32, 64, 1000] {
                let end = min(500, offset + length)
                XCTAssertEqual(try r.read(offset: Int64(offset), length: length), p[offset ..< end])
            }
        }
        XCTAssertEqual(try r.read(offset: 400, length: Int.max), p[400 ..< 500], "huge length is cut, no overflow")
        XCTAssertThrowsError(try r.read(offset: 501, length: 1))
        XCTAssertThrowsError(try r.read(offset: -1, length: 1))
    }

    func testEveryByteTamperFails() throws {
        let c = try encryptFile(sample(40), key: key)
        for i in 0 ..< c.count {
            var t = c
            t[i] ^= 0x01
            XCTAssertThrowsError(try decryptFile(t, key: key), "byte \(i)")
        }
    }

    func testEveryTruncationFails() throws {
        let c = try encryptFile(sample(40), key: key)
        for length in 0 ..< c.count {
            XCTAssertThrowsError(try decryptFile(Data(c.prefix(length)), key: key), "length \(length)")
        }
    }

    func testExtraBytesFail() throws {
        let c = try encryptFile(sample(48), key: key)
        XCTAssertThrowsError(try decryptFile(c + Data([0]), key: key))
        XCTAssertThrowsError(try decryptFile(c + c.suffix(stride), key: key), "repeated last chunk")
    }

    private func chunks(_ c: Data) -> (header: Data, chunks: [Data]) {
        var out: [Data] = []
        var i = 88
        while i < c.count {
            out.append(Data(c[i ..< min(c.count, i + stride)]))
            i += stride
        }
        return (Data(c.prefix(88)), out)
    }

    func testReorderChunksFails() throws {
        let (h, cs) = chunks(try encryptFile(sample(48), key: key))
        XCTAssertEqual(cs.count, 3)
        XCTAssertThrowsError(try decryptFile(h + cs[1] + cs[0] + cs[2], key: key))
        XCTAssertThrowsError(try decryptFile(h + cs[0] + cs[2] + cs[1], key: key))
    }

    func testDropChunkFails() throws {
        let (h, cs) = chunks(try encryptFile(sample(48), key: key))
        XCTAssertThrowsError(try decryptFile(h + cs[0] + cs[2], key: key), "middle dropped")
        XCTAssertThrowsError(try decryptFile(h + cs[0] + cs[1], key: key), "last dropped")
        XCTAssertThrowsError(try decryptFile(h + cs[1] + cs[2], key: key), "first dropped")
        XCTAssertThrowsError(try decryptFile(h + cs[0] + cs[0] + cs[1] + cs[2], key: key), "duplicated")
    }

    func testWrongKeyFailsWithNoOutput() throws {
        let c = try encryptFile(sample(100), key: key)
        XCTAssertThrowsError(try EncryptedFileReader(source: DataSource(c), wrappingKey: SymmetricKey(size: .bits256))) {
            XCTAssertEqual($0 as? VaultError, .authenticationFailed)
        }
    }

    func testTamperedMiddleChunkGivesNoReadAllOutput() throws {
        var c = try encryptFile(sample(48), key: key)
        c[88 + stride + 20] ^= 0x80
        let r = try EncryptedFileReader(source: DataSource(c), wrappingKey: key)
        XCTAssertThrowsError(try r.readAll(limit: 1000))
        XCTAssertEqual(try r.read(offset: 0, length: 16), sample(16), "earlier chunks still authentic")
    }

    func testWrongKindFails() throws {
        let c = try encryptFile(sample(10), key: key, kind: .media)
        XCTAssertThrowsError(try decryptFile(c, key: key, kind: .index))
    }

    func testExpectedFileIDRefusesSwappedFile() throws {
        let idA = Data(repeating: 0xA, count: 16)
        let a = try encryptFile(sample(40), key: key, id: idA)
        XCTAssertNoThrow(try EncryptedFileReader(source: DataSource(a), wrappingKey: key, expectedFileID: idA))
        XCTAssertThrowsError(try EncryptedFileReader(source: DataSource(a), wrappingKey: key,
                                                     expectedFileID: Data(repeating: 0xB, count: 16)))
    }

    func testHeaderSwapBetweenFilesFails() throws {
        let a = try encryptFile(sample(40), key: key)
        let b = try encryptFile(sample(40), key: key)
        XCTAssertThrowsError(try decryptFile(a.prefix(88) + b.dropFirst(88), key: key))
    }

    func testFileSinkAndSourceRoundTrip() throws {
        let url = tempURL("file")
        defer { try? FileManager.default.removeItem(at: url) }
        let p = sample(5000)
        let sink = try FileSink(url: url)
        let w = try EncryptedFileWriter(sink: sink, wrappingKey: key, kind: .media, chunkSize: 1024)
        try w.append(p)
        try w.finish()
        try sink.close()
        let onDisk = try Data(contentsOf: url)
        XCTAssertNil(onDisk.range(of: p.prefix(64)), "no plaintext on disk")
        let r = try EncryptedFileReader(source: try FileSource(url: url), wrappingKey: key)
        XCTAssertEqual(try r.readAll(limit: 10000), p)
        XCTAssertEqual(try r.read(offset: 1000, length: 100), p[1000 ..< 1100])
    }
}
