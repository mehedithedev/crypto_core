// The metadata index (names, dates, albums, thumbnails) as one encrypted file, loaded in memory.
// The app chooses what goes inside; this file only seals and opens the bytes.
import Foundation
import CryptoKit

public enum EncryptedIndex {
    /// Largest index this will decrypt into memory.
    public static let maxSize = 512 << 20

    public static func seal(_ plaintext: Data, mdk: SymmetricKey) throws -> Data {
        let sink = DataSink()
        let writer = try EncryptedFileWriter(sink: sink, wrappingKey: KeyHierarchy.indexKey(mdk: mdk), kind: .index)
        var start = plaintext.startIndex
        while start < plaintext.endIndex {
            let end = min(start + (1 << 20), plaintext.endIndex)
            try writer.append(plaintext[start ..< end])
            start = end
        }
        try writer.finish()
        return sink.data
    }

    public static func open(_ sealed: Data, mdk: SymmetricKey) throws -> Data {
        try EncryptedFileReader(source: DataSource(sealed), wrappingKey: KeyHierarchy.indexKey(mdk: mdk),
                                expectedKind: .index).readAll(limit: maxSize)
    }

    /// Atomic replace, data protection class A.
    // https://developer.apple.com/documentation/foundation/data/write(to:options:)
    // https://developer.apple.com/documentation/foundation/nsdata/writingoptions
    public static func save(_ plaintext: Data, mdk: SymmetricKey, to url: URL) throws {
        try seal(plaintext, mdk: mdk).write(to: url, options: [.atomic, .completeFileProtection])
    }

    // https://developer.apple.com/documentation/foundation/data/init(contentsof:options:)
    public static func load(from url: URL, mdk: SymmetricKey) throws -> Data {
        try open(Data(contentsOf: url, options: []), mdk: mdk)
    }
}
