// Export archive: one file holding many encrypted entries and an encrypted manifest.
// Its key comes from the recovery key (via the export root), never from the vault key.
// Layout: archive header, then for each entry [plaintext length u64][vault file], then
// the manifest as the last vault file. Details: Core/FORMAT.md.
import Foundation
import CryptoKit

public struct ArchiveEntry: Equatable, Sendable {
    public let id: Data
    public let plaintextLength: Int64
    /// SHA-256 of the entry's plaintext, checked after every read.
    public let sha256: Data
}

enum ArchiveFormat {
    static let magic: [UInt8] = Array("VLTA".utf8)
    static let version: UInt16 = 1
    /// magic 4, version 2, reserved 2, archive id 16, salt 32.
    static let headerSize = 56
    static let manifestLimit = 64 << 20

    static func key(root: SymmetricKey, archiveID: Data, salt: Data) -> SymmetricKey {
        KDF.hkdf(root, salt: salt, info: Data("vault.v1.export-archive".utf8) + archiveID)
    }
}

/// Writes an archive in one pass, so the output can stream to a file the user picks.
/// If any call throws, the archive is unusable: delete it and start again.
public final class ArchiveWriter {
    public let archiveID: Data
    private let sink: ByteSink
    private let archiveKey: SymmetricKey
    private let chunkSize: Int
    private var manifest: [ArchiveEntry] = []
    private var finished = false

    public init(sink: ByteSink, exportRoot: SymmetricKey, chunkSize: Int = 1 << 20) throws {
        let archiveID = try Bytes.random(16)
        let salt = try Bytes.random(32)
        var w = ByteWriter()
        w.bytes(ArchiveFormat.magic)
        w.uint(ArchiveFormat.version)
        w.uint(UInt16(0))
        w.bytes(archiveID)
        w.bytes(salt)
        self.archiveID = archiveID
        self.sink = sink
        self.archiveKey = ArchiveFormat.key(root: exportRoot, archiveID: archiveID, salt: salt)
        self.chunkSize = chunkSize
        try sink.write(w.data)
    }

    /// Adds one entry. `body` receives an `append` function and must pass exactly
    /// `plaintextLength` bytes through it.
    // https://developer.apple.com/documentation/cryptokit/hashfunction
    public func addEntry(id: Data, plaintextLength: Int64,
                         body: ((Data) throws -> Void) throws -> Void) throws {
        guard !finished, id.count == 16, id != archiveID, plaintextLength >= 0,
              !manifest.contains(where: { $0.id == id }) else { throw VaultError.invalidArgument }
        try sink.write(Bytes.bigEndian(UInt64(plaintextLength)))
        let writer = try EncryptedFileWriter(sink: sink, wrappingKey: archiveKey, kind: .exportEntry,
                                             fileID: id, chunkSize: chunkSize)
        var hasher = SHA256()
        try body { data in
            hasher.update(data: data)
            try writer.append(data)
        }
        guard writer.plaintextLength == plaintextLength else { throw VaultError.invalidArgument }
        try writer.finish()
        manifest.append(ArchiveEntry(id: id, plaintextLength: plaintextLength, sha256: Data(hasher.finalize())))
    }

    /// Re-encrypts a vault file into the archive chunk by chunk. No plaintext touches disk.
    public func addEntry(copying reader: EncryptedFileReader) throws {
        try addEntry(id: reader.fileID, plaintextLength: reader.plaintextLength) { append in
            try reader.forEachChunk(append)
        }
    }

    public func addEntry(id: Data, data: Data) throws {
        try addEntry(id: id, plaintextLength: Int64(data.count)) { append in try append(data) }
    }

    /// Writes the manifest. The archive is incomplete until this returns.
    public func finish() throws {
        guard !finished else { throw VaultError.invalidArgument }
        finished = true
        var w = ByteWriter()
        w.uint(UInt32(manifest.count))
        for entry in manifest {
            w.bytes(entry.id)
            w.uint(UInt64(entry.plaintextLength))
            w.bytes(entry.sha256)
        }
        try sink.write(Bytes.bigEndian(UInt64(w.data.count)))
        let writer = try EncryptedFileWriter(sink: sink, wrappingKey: archiveKey, kind: .exportManifest,
                                             fileID: archiveID, chunkSize: chunkSize)
        try writer.append(w.data)
        try writer.finish()
    }
}

/// Opens an archive. Opening checks the archive key and the whole manifest; it finds
/// every entry but decrypts none. Not thread safe: use from one queue.
public final class ArchiveReader {
    public let archiveID: Data
    public let entries: [ArchiveEntry]
    private let source: ByteSource
    private let archiveKey: SymmetricKey
    private let ranges: [(start: Int64, count: Int64)]

    public init(source: ByteSource, exportRoot: SymmetricKey) throws {
        guard source.count >= Int64(ArchiveFormat.headerSize) else { throw VaultError.badFormat }
        var r = ByteReader(try source.read(at: 0, count: ArchiveFormat.headerSize))
        guard try r.bytes(4) == Data(ArchiveFormat.magic) else { throw VaultError.badFormat }
        guard try r.uint(UInt16.self) == ArchiveFormat.version else { throw VaultError.unsupportedVersion }
        guard try r.uint(UInt16.self) == 0 else { throw VaultError.badFormat }
        let archiveID = try r.bytes(16)
        let salt = try r.bytes(32)
        let key = ArchiveFormat.key(root: exportRoot, archiveID: archiveID, salt: salt)

        // Walk the entries using each length prefix and chunk size. Nothing here is trusted
        // yet: a wrong value only makes a later authentication fail.
        var ranges: [(start: Int64, count: Int64)] = []
        var offset = Int64(ArchiveFormat.headerSize)
        while offset < source.count {
            guard source.count - offset >= Int64(8 + FileHeader.size) else { throw VaultError.badFormat }
            var lengthReader = ByteReader(try source.read(at: offset, count: 8))
            let length = try lengthReader.uint(UInt64.self)
            guard length <= UInt64(source.count) else { throw VaultError.badFormat }
            let header = try FileHeader.parse(source.read(at: offset + 8, count: FileHeader.size)).header
            let plain = Int64(length)
            let size = Int64(header.chunkSize)
            let chunks = max(1, (plain + size - 1) / size)
            let total = Int64(FileHeader.size) + plain + chunks * Int64(GCM.overhead)
            guard total <= source.count - offset - 8 else { throw VaultError.badFormat }
            ranges.append((offset + 8, total))
            offset += 8 + total
        }
        guard let manifestRange = ranges.popLast() else { throw VaultError.badFormat }

        let manifestReader = try EncryptedFileReader(
            source: SliceSource(source, start: manifestRange.start, count: manifestRange.count),
            wrappingKey: key, expectedKind: .exportManifest)
        guard manifestReader.fileID == archiveID else { throw VaultError.authenticationFailed }
        var m = ByteReader(try manifestReader.readAll(limit: ArchiveFormat.manifestLimit))
        let count = Int(try m.uint(UInt32.self))
        guard count == ranges.count else { throw VaultError.authenticationFailed }
        var entries: [ArchiveEntry] = []
        for _ in 0 ..< count {
            let id = try m.bytes(16)
            let length = try m.uint(UInt64.self)
            guard length <= UInt64(Int64.max) else { throw VaultError.badFormat }
            entries.append(ArchiveEntry(id: id, plaintextLength: Int64(length), sha256: try m.bytes(32)))
        }
        try m.expectEnd()

        self.archiveID = archiveID
        self.entries = entries
        self.source = source
        self.archiveKey = key
        self.ranges = ranges
    }

    /// A reader for one entry. Checks the entry is the one the manifest names at this place.
    public func openEntry(_ index: Int) throws -> EncryptedFileReader {
        guard entries.indices.contains(index) else { throw VaultError.invalidArgument }
        let range = ranges[index]
        let reader = try EncryptedFileReader(source: SliceSource(source, start: range.start, count: range.count),
                                             wrappingKey: archiveKey, expectedKind: .exportEntry)
        guard reader.fileID == entries[index].id,
              reader.plaintextLength == entries[index].plaintextLength else {
            throw VaultError.authenticationFailed
        }
        return reader
    }

    /// Streams one entry's plaintext to `body`, then checks its SHA-256 against the manifest.
    /// Treat what `body` received as unverified until this returns without error.
    // https://developer.apple.com/documentation/cryptokit/hashfunction
    public func readEntry(_ index: Int, _ body: (Data) throws -> Void) throws {
        let reader = try openEntry(index)
        var hasher = SHA256()
        try reader.forEachChunk { chunk in
            hasher.update(data: chunk)
            try body(chunk)
        }
        guard Bytes.constantTimeEqual(Data(hasher.finalize()), entries[index].sha256) else {
            throw VaultError.authenticationFailed
        }
    }

    /// The verify step: decrypts every entry in memory, one chunk at a time, and checks every hash.
    public func verify() throws {
        for index in entries.indices { try readEntry(index) { _ in } }
    }
}
