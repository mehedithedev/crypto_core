import XCTest
import CryptoKit
@testable import VaultCore

final class RecoveryKeyTests: XCTestCase {
    /// Fixed key so the typo test is the same every run.
    let fixed = try! RecoveryKey(key: SymmetricKey(data: Data((0 ..< 32).map { UInt8($0 &* 7 &+ 3) })))

    func testDisplayFormat() {
        let text = RecoveryKey.generate().displayString
        XCTAssertEqual(text.count, 14 * 4 + 13)
        let groups = text.split(separator: "-")
        XCTAssertEqual(groups.count, 14)
        let alphabet = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        for g in groups {
            XCTAssertEqual(g.count, 4)
            XCTAssertTrue(g.allSatisfy { alphabet.contains($0) })
        }
    }

    func testParseRoundTripAndLenientInput() throws {
        let key = RecoveryKey.generate()
        let text = key.displayString
        XCTAssertEqual(raw(try RecoveryKey(parsing: text).key), raw(key.key))
        XCTAssertEqual(raw(try RecoveryKey(parsing: text.lowercased()).key), raw(key.key))
        XCTAssertEqual(raw(try RecoveryKey(parsing: text.replacingOccurrences(of: "-", with: " ")).key), raw(key.key))
        XCTAssertEqual(raw(try RecoveryKey(parsing: text.replacingOccurrences(of: "-", with: "")).key), raw(key.key))
        let lookalikes = text.replacingOccurrences(of: "O", with: "0")
            .replacingOccurrences(of: "I", with: "1").replacingOccurrences(of: "B", with: "8")
        XCTAssertEqual(raw(try RecoveryKey(parsing: lookalikes).key), raw(key.key))
    }

    func testEverySingleTypoRejected() {
        let text = Array(fixed.displayString.replacingOccurrences(of: "-", with: ""))
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var tried = 0
        for i in text.indices {
            for c in alphabet where c != text[i] {
                var t = text
                t[i] = c
                XCTAssertThrowsError(try RecoveryKey(parsing: String(t)), "position \(i) as \(c)") {
                    XCTAssertEqual($0 as? VaultError, .invalidRecoveryKey)
                }
                tried += 1
            }
        }
        XCTAssertEqual(tried, 56 * 31)
    }

    func testSwappedNeighboursRejected() {
        let text = Array(fixed.displayString.replacingOccurrences(of: "-", with: ""))
        for i in 0 ..< text.count - 1 where text[i] != text[i + 1] {
            var t = text
            t.swapAt(i, i + 1)
            XCTAssertThrowsError(try RecoveryKey(parsing: String(t)), "swap at \(i)")
        }
    }

    func testBadLengthAndCharactersRejected() {
        let text = fixed.displayString
        XCTAssertThrowsError(try RecoveryKey(parsing: String(text.dropLast())))
        XCTAssertThrowsError(try RecoveryKey(parsing: text + "A"))
        XCTAssertThrowsError(try RecoveryKey(parsing: ""))
        XCTAssertThrowsError(try RecoveryKey(parsing: String(text.dropLast()) + "!"))
        XCTAssertThrowsError(try RecoveryKey(parsing: String(text.dropLast()) + "\u{E9}"))
    }

    func testRetypeCheck() {
        let key = RecoveryKey.generate()
        XCTAssertTrue(key.matches(retyped: key.displayString.lowercased()))
        XCTAssertFalse(key.matches(retyped: RecoveryKey.generate().displayString))
        XCTAssertFalse(key.matches(retyped: "not a key"))
    }
}
