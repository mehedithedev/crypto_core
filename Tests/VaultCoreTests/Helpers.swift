import Foundation
import CryptoKit
@testable import VaultCore

func hex(_ s: String) -> Data {
    let c = Array(s.utf8)
    var out = Data()
    var i = 0
    while i + 1 < c.count {
        out.append(UInt8(String(decoding: c[i ... i + 1], as: UTF8.self), radix: 16)!)
        i += 2
    }
    return out
}

func raw(_ key: SymmetricKey) -> Data { key.withUnsafeBytes { Data($0) } }

/// Fixed, non-random plaintext of length n.
func sample(_ n: Int) -> Data { Data((0 ..< n).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 7) }) }

func encryptFile(_ p: Data, key: SymmetricKey, chunk: Int = 16, kind: FileKind = .media, id: Data? = nil) throws -> Data {
    let sink = DataSink()
    let w = try EncryptedFileWriter(sink: sink, wrappingKey: key, kind: kind, fileID: id, chunkSize: chunk)
    try w.append(p)
    try w.finish()
    return sink.data
}

func decryptFile(_ c: Data, key: SymmetricKey, kind: FileKind? = nil) throws -> Data {
    try EncryptedFileReader(source: DataSource(c), wrappingKey: key, expectedKind: kind).readAll(limit: 1 << 30)
}

func tempURL(_ name: String) -> URL {
    FileManager.default.temporaryDirectory.appendingPathComponent("vaultcore-\(UUID().uuidString)-\(name)")
}
