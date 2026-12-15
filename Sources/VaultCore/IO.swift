// Where encrypted bytes come from and go to. Files get data protection class A.
import Foundation

/// Random-access input. Readers ask for exact ranges.
public protocol ByteSource: AnyObject {
    var count: Int64 { get }
    func read(at offset: Int64, count: Int) throws -> Data
}

/// Append-only output.
public protocol ByteSink: AnyObject {
    func write(_ data: Data) throws
}

public final class DataSource: ByteSource {
    private let data: Data
    public var count: Int64 { Int64(data.count) }

    public init(_ data: Data) { self.data = data }

    public func read(at offset: Int64, count n: Int) throws -> Data {
        guard offset >= 0, n >= 0, offset <= count, Int64(n) <= count - offset else { throw VaultError.badFormat }
        let start = data.startIndex + Int(offset)
        return Data(data[start ..< start + n])
    }
}

public final class DataSink: ByteSink {
    public private(set) var data = Data()
    public init() {}
    public func write(_ d: Data) throws { data.append(d) }
}

/// A window into another source, used for entries inside an archive.
final class SliceSource: ByteSource {
    private let base: ByteSource
    private let start: Int64
    let count: Int64

    init(_ base: ByteSource, start: Int64, count: Int64) {
        self.base = base
        self.start = start
        self.count = count
    }

    func read(at offset: Int64, count n: Int) throws -> Data {
        guard offset >= 0, n >= 0, offset <= count, Int64(n) <= count - offset else { throw VaultError.badFormat }
        return try base.read(at: start + offset, count: n)
    }
}

/// Reads an encrypted file on disk. Not thread safe: use from one queue.
public final class FileSource: ByteSource {
    private let handle: FileHandle
    public let count: Int64

    // https://developer.apple.com/documentation/foundation/filemanager/attributesofitem(atpath:)
    // https://developer.apple.com/documentation/foundation/fileattributekey/size
    // https://developer.apple.com/documentation/foundation/url/path(percentencoded:)
    // https://developer.apple.com/documentation/foundation/filehandle/init(forreadingfrom:)
    public init(url: URL) throws {
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path(percentEncoded: false))
        guard let size = (attributes[.size] as? NSNumber)?.int64Value else { throw VaultError.io }
        handle = try FileHandle(forReadingFrom: url)
        count = size
    }

    // https://developer.apple.com/documentation/foundation/filehandle/seek(tooffset:)
    // https://developer.apple.com/documentation/foundation/filehandle/read(uptocount:)
    public func read(at offset: Int64, count n: Int) throws -> Data {
        guard offset >= 0, n >= 0, offset <= count, Int64(n) <= count - offset else { throw VaultError.badFormat }
        try handle.seek(toOffset: UInt64(offset))
        var out = Data()
        while out.count < n {
            guard let part = try handle.read(upToCount: n - out.count), !part.isEmpty else { throw VaultError.io }
            out.append(part)
        }
        return out
    }

    // https://developer.apple.com/documentation/foundation/filehandle/close()
    deinit { try? handle.close() }
}

/// Creates a new file with data protection class A (unreadable while the phone is locked)
/// and appends to it. Overwrites a file already at the path: callers pick unique names.
public final class FileSink: ByteSink {
    private let handle: FileHandle

    // https://developer.apple.com/documentation/foundation/filemanager/createfile(atpath:contents:attributes:)
    // https://developer.apple.com/documentation/foundation/fileattributekey/protectionkey
    // https://developer.apple.com/documentation/foundation/fileprotectiontype/complete
    // https://developer.apple.com/documentation/foundation/filehandle/init(forwritingto:)
    public init(url: URL) throws {
        let created = FileManager.default.createFile(
            atPath: url.path(percentEncoded: false),
            contents: nil,
            attributes: [.protectionKey: FileProtectionType.complete])
        guard created else { throw VaultError.io }
        handle = try FileHandle(forWritingTo: url)
    }

    // https://developer.apple.com/documentation/foundation/filehandle/write(contentsof:)
    public func write(_ data: Data) throws {
        try handle.write(contentsOf: data)
    }

    // https://developer.apple.com/documentation/foundation/filehandle/close()
    public func close() throws { try handle.close() }

    deinit { try? handle.close() }
}
