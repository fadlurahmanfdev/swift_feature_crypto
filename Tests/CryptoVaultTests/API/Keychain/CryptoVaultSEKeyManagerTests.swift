import CryptoKit
import XCTest

@testable import CryptoVault

final class CryptoVaultSEKeyManagerTests: XCTestCase {
    private let manager = CryptoVaultSEKeyManager()

    func testReportsTheSecureEnclave() {
        XCTAssertEqual(manager.isSecureEnclaveAvailable(), SecureEnclave.isAvailable)
    }

    func testContainsKey() throws {
        XCTAssertFalse(try manager.containsKey(tag: "test.missing.\(UUID().uuidString)"))
        XCTAssertThrowsError(try manager.containsKey(tag: "")) {
            XCTAssertEqual($0 as? CryptoVaultError, .invalidConfiguration)
        }
    }
}
