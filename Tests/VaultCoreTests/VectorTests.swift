// Published known-answer vectors. Sources are named beside each test; values copied from them.
import XCTest
import CryptoKit
@testable import VaultCore

final class VectorTests: XCTestCase {
    // RFC 6234 section 8.5, TEST1.
    func testSHA256abc() {
        XCTAssertEqual(Data(SHA256.hash(data: Data("abc".utf8))),
                       hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"))
    }

    // RFC 5869 appendix A.1, test case 1.
    func testHKDFCase1() {
        let okm = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")),
            salt: hex("000102030405060708090a0b0c"), info: hex("f0f1f2f3f4f5f6f7f8f9"), outputByteCount: 42)
        XCTAssertEqual(raw(okm), hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"))
    }

    // RFC 5869 appendix A.3, test case 3 (empty salt and info), through our own wrapper's call shape.
    func testHKDFCase3() {
        let okm = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")),
            salt: Data(), info: Data(), outputByteCount: 42)
        XCTAssertEqual(raw(okm), hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"))
        let ours = KDF.hkdf(SymmetricKey(data: hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")), info: Data())
        XCTAssertEqual(raw(ours), hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"))
    }

    // RFC 7914 section 11, PBKDF2-HMAC-SHA256.
    func testPBKDF2Vectors() throws {
        XCTAssertEqual(
            try PBKDF2.sha256(password: Data("passwd".utf8), salt: Data("salt".utf8), rounds: 1, length: 64),
            hex("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"))
        XCTAssertEqual(
            try PBKDF2.sha256(password: Data("Password".utf8), salt: Data("NaCl".utf8), rounds: 80000, length: 64),
            hex("4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"))
    }

    // RFC 4648 section 10.
    func testBase32Vectors() throws {
        let pairs = [("", ""), ("f", "MY======"), ("fo", "MZXQ===="), ("foo", "MZXW6==="),
                     ("foob", "MZXW6YQ="), ("fooba", "MZXW6YTB"), ("foobar", "MZXW6YTBOI======")]
        for (plain, encoded) in pairs {
            XCTAssertEqual(Base32.encode(Data(plain.utf8)), encoded)
            XCTAssertEqual(try Base32.decode(encoded), Data(plain.utf8))
        }
        XCTAssertThrowsError(try Base32.decode("MZXW1"))  // 1 is not in the alphabet
        XCTAssertThrowsError(try Base32.decode("M"))      // stray bits
    }

    // McGrew and Viega, "The Galois/Counter Mode of Operation (GCM)", May 31 2005, test case 16
    // (AES-256, 96-bit IV, with additional data). Also pins the nonce, ciphertext, tag layout.
    // https://developer.apple.com/documentation/cryptokit/aes/gcm/seal(_:using:nonce:authenticating:)
    // https://developer.apple.com/documentation/cryptokit/aes/gcm/sealedbox
    func testAESGCMCase16() throws {
        let key = SymmetricKey(data: hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"))
        let p = hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
        let a = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        let iv = hex("cafebabefacedbaddecaf888")
        let c = hex("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662")
        let t = hex("76fc6ece0f4e1768cddf8853bb2d551b")

        let box = try AES.GCM.seal(p, using: key, nonce: try AES.GCM.Nonce(data: iv), authenticating: a)
        XCTAssertEqual(box.ciphertext, c)
        XCTAssertEqual(box.tag, t)
        XCTAssertEqual(box.combined, iv + c + t, "combined layout is nonce, ciphertext, tag")
        XCTAssertEqual(try GCM.open(iv + c + t, key: key, aad: a), p)
        XCTAssertThrowsError(try GCM.open(iv + c + t, key: key, aad: a + Data([0])))
    }
}
