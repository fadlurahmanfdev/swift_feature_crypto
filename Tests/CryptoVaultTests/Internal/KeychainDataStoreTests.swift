import XCTest

@testable import CryptoVault

#if os(iOS)
final class KeychainDataStoreTests: XCTestCase {
    func testKeychainStoreFollowsTheRules() throws {
        try SecureDataStoreConformance.check {
            try KeychainDataStore(service: $0, accessibility: .whenUnlockedThisDeviceOnly)
        }
    }

    func testServiceAndAccountAreValidated() throws {
        for service in ["", String(repeating: "a", count: 129)] {
            XCTAssertThrowsError(try KeychainDataStore(service: service, accessibility: .afterFirstUnlockThisDeviceOnly)) {
                XCTAssertEqual($0 as? CryptoVaultError, .invalidConfiguration)
            }
        }
        let store = try KeychainDataStore(service: "com.cryptovault.tests.valid", accessibility: .whenUnlockedThisDeviceOnly)
        XCTAssertThrowsError(try store.save(Data([1]), account: ""))
    }
}
#endif
