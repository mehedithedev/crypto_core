// The vault file format: a header with a wrapped file key, then AES-256-GCM chunks.
// Layout and reasons: Core/FORMAT.md.
import Foundation
import CryptoKit

public enum FileKind: UInt8, Sendable {
    case media = 1
    case index = 2
    case exportEntry = 3
    case exportManifest = 4
}

struct FileHeader {
    static let magic: [UInt8] = Array("VLTF".utf8)
    static let version: UInt16 = 1
    /// magic 4, version 2, kind 1, reserved 1, chunk size 4, file id 16.
    static let prefixSize = 28
    static let size = prefixSize + KeyWrap.size
    static let defaultChunkSize = 1 << 20
    static let chunkSizeRange = 16 ... (16 << 20)

    let kind: FileKind
    let chunkSize: Int
    let fileID: Data
    /// Every header byte before the wrapped key. Authenticated by the key wrap and by every chunk.
    let prefix: Data

    init(kind: FileKind, chunkSize: Int, fileID: Data) {
        var w = ByteWriter()
        w.bytes(Self.magic)
        w.uint(Self.version)
        w.uint(kind.rawValue)
        w.uint(UInt8(0))
        w.uint(UInt32(chunkSize))
        w.bytes(fileID)
        self.kind = kind
        self.chunkSize = chunkSize
        self.fileID = fileID
        self.prefix = w.data
    }

    static func parse(_ data: Data) throws -> (header: FileHeader, wrappedKey: Data) {
        var r = ByteReader(data)
        guard try r.bytes(4) == Data(magic) else { throw VaultError.badFormat }
        guard try r.uint(UInt16.self) == version else { throw VaultError.unsupportedVersion }
        guard let kind = FileKind(rawValue: try r.uint(UInt8.self)) else { throw VaultError.badFormat }
        guard try r.uint(UInt8.self) == 0 else { throw VaultError.badFormat }
        let chunkSize = Int(try r.uint(UInt32.self))
        guard chunkSizeRange.contains(chunkSize) else { throw VaultError.badFormat }
        let fileID = try r.bytes(16)
        let wrapped = try r.bytes(KeyWrap.size)
        try r.expectEnd()
        return (FileHeader(kind: kind, chunkSize: chunkSize, fileID: fileID), wrapped)
    }

    /// Authenticated data for chunk `index`: header prefix, index, and whether it is the last chunk.
    /// This stops chunks being reordered, dropped, repeated, or the file being cut short.
    func chunkAAD(index: Int64, final: Bool) -> Data {
        var w = ByteWriter()
        w.bytes(prefix)
        w.uint(UInt64(index))
        w.uint(UInt8(final ? 1 : 0))
        return w.data
    }
}

/// Encrypts a stream into the vault file format. Holds at most one chunk of plaintext
/// plus what the caller passes to one `append`. Feed it pieces of about one chunk.
public final class EncryptedFileWriter {
    public let fileID: Data
    public private(set) var plaintextLength: Int64 = 0
    private let header: FileHeader
    private let fileKey: SymmetricKey
    private let sink: ByteSink
    private var buffer = Data()
    private var nextIndex: Int64 = 0
    private var finished = false

    /// - Parameters:
    ///   - wrappingKey: the key that wraps this file's own random key
    ///     (`KeyHierarchy.fileWrappingKey`, the index key, or an export archive key).
    ///   - fileID: 16 bytes; random if nil.
    // https://developer.apple.com/documentation/cryptokit/symmetrickey/init(size:)
    // https://developer.apple.com/documentation/cryptokit/symmetrickeysize/bits256
    public init(sink: ByteSink, wrappingKey: SymmetricKey, kind: FileKind,
                fileID: Data? = nil, chunkSize: Int = 1 << 20) throws {
        guard FileHeader.chunkSizeRange.contains(chunkSize) else { throw VaultError.invalidArgument }
        let id = try fileID ?? Bytes.random(16)
        guard id.count == 16 else { throw VaultError.invalidArgument }
        let header = FileHeader(kind: kind, chunkSize: chunkSize, fileID: id)
        let fileKey = SymmetricKey(size: .bits256)
        let wrapped = try KeyWrap.wrap(fileKey, with: wrappingKey, aad: header.prefix)
        self.header = header
        self.fileKey = fileKey
        self.fileID = id
        self.sink = sink
        try sink.write(header.prefix + wrapped)
    }

    public func append(_ data: Data) throws {
        guard !finished else { throw VaultError.invalidArgument }
        buffer.append(data)
        plaintextLength += Int64(data.count)
        let size = header.chunkSize
        var start = buffer.startIndex
        // Keep the last full chunk back: only finish() knows which chunk is final.
        while buffer.endIndex - start > size {
            try emit(buffer[start ..< start + size], final: false)
            start += size
        }
        if start != buffer.startIndex { buffer = Data(buffer[start...]) }
    }

    /// Writes the final chunk (possibly empty). The file is incomplete until this returns.
    public func finish() throws {
        guard !finished else { throw VaultError.invalidArgument }
        finished = true
        try emit(buffer, final: true)
        buffer = Data()
    }

    // https://developer.apple.com/documentation/objectivec/autoreleasepool(invoking:)
    private func emit(_ chunk: Data, final: Bool) throws {
        let aad = header.chunkAAD(index: nextIndex, final: final)
        try autoreleasepool {
            try sink.write(GCM.seal(chunk, key: fileKey, aad: aad))
        }
        nextIndex += 1
    }
}

/// Opens a vault file and decrypts any byte range, one chunk at a time. Every chunk is
/// authenticated before any of its bytes are returned. Opening checks the key and the last
/// chunk, so `plaintextLength` is trusted. Not thread safe: use from one queue.
public final class EncryptedFileReader {
    public let kind: FileKind
    public let fileID: Data
    public let plaintextLength: Int64
    public let chunkCount: Int64
    public var chunkSize: Int { header.chunkSize }
    private let header: FileHeader
    private let fileKey: SymmetricKey
    private let source: ByteSource
    private var cache: (index: Int64, data: Data)?

    /// - Parameter expectedFileID: pass the id the index has for this file, so a whole file
    ///   copied over another file's name is refused.
    public init(source: ByteSource, wrappingKey: SymmetricKey, expectedKind: FileKind? = nil,
                expectedFileID: Data? = nil) throws {
        guard source.count >= Int64(FileHeader.size) else { throw VaultError.badFormat }
        let (header, wrapped) = try FileHeader.parse(source.read(at: 0, count: FileHeader.size))
        if let expectedKind, header.kind != expectedKind { throw VaultError.badFormat }
        let fileKey = try KeyWrap.unwrap(wrapped, with: wrappingKey, aad: header.prefix)
        if let expectedFileID, !Bytes.constantTimeEqual(expectedFileID, header.fileID) {
            throw VaultError.authenticationFailed
        }

        let body = source.count - Int64(FileHeader.size)
        let stride = Int64(header.chunkSize + GCM.overhead)
        guard body >= Int64(GCM.overhead) else { throw VaultError.badFormat }
        let count = body / stride + (body % stride == 0 ? 0 : 1)
        let last = body - (count - 1) * stride
        guard last >= Int64(GCM.overhead) else { throw VaultError.badFormat }

        self.header = header
        self.fileKey = fileKey
        self.source = source
        self.kind = header.kind
        self.fileID = header.fileID
        self.chunkCount = count
        self.plaintextLength = (count - 1) * Int64(header.chunkSize) + (last - Int64(GCM.overhead))
        _ = try chunk(count - 1)
    }

    /// Decrypts one chunk. The last chunk read is kept for the next call.
    // https://developer.apple.com/documentation/objectivec/autoreleasepool(invoking:)
    public func chunk(_ index: Int64) throws -> Data {
        guard index >= 0, index < chunkCount else { throw VaultError.invalidArgument }
        if let cache, cache.index == index { return cache.data }
        let stride = Int64(header.chunkSize + GCM.overhead)
        let offset = Int64(FileHeader.size) + index * stride
        let length = Int(min(stride, source.count - offset))
        let aad = header.chunkAAD(index: index, final: index == chunkCount - 1)
        let plain = try autoreleasepool {
            try GCM.open(source.read(at: offset, count: length), key: fileKey, aad: aad)
        }
        cache = (index, plain)
        return plain
    }

    /// Plaintext bytes in `offset ..< offset + length`, cut at the end of the file.
    /// The whole range is returned at once: for video, ask for about one chunk per call.
    public func read(offset: Int64, length: Int) throws -> Data {
        guard offset >= 0, length >= 0, offset <= plaintextLength else { throw VaultError.invalidArgument }
        let end = offset + min(Int64(length), plaintextLength - offset)
        let size = Int64(header.chunkSize)
        var out = Data(capacity: Int(end - offset))
        var position = offset
        while position < end {
            let index = position / size
            let plain = try chunk(index)
            let from = Int(position - index * size)
            let to = Int(min(end - index * size, Int64(plain.count)))
            out.append(plain[plain.startIndex + from ..< plain.startIndex + to])
            position = index * size + Int64(to)
        }
        return out
    }

    /// Calls `body` with each chunk in order. If a later chunk fails, earlier chunks were
    /// already delivered (each one authentic), so the caller must discard them on error.
    // https://developer.apple.com/documentation/objectivec/autoreleasepool(invoking:)
    public func forEachChunk(_ body: (Data) throws -> Void) throws {
        var index: Int64 = 0
        while index < chunkCount {
            try autoreleasepool { try body(chunk(index)) }
            index += 1
        }
    }

    /// Whole plaintext in memory, or nothing on any error.
    public func readAll(limit: Int) throws -> Data {
        guard plaintextLength <= Int64(limit) else { throw VaultError.tooLarge }
        var out = Data(capacity: Int(plaintextLength))
        try forEachChunk { out.append($0) }
        return out
    }
}
