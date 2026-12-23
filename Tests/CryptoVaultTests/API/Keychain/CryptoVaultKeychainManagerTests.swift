import XCTest

@testable import CryptoVault

final class CryptoVaultKeychainManagerTests: XCTestCase {
    private let store = CryptoVaultKeychainManager()

    func testAnEmptyAccountIsRefused() {
        for call in [{ try self.store.save(Data([1]), account: "") }, { _ = try self.store.load(account: "") }, { try self.store.delete(account: "") }] {
            XCTAssertThrowsError(try call()) { XCTAssertEqual($0 as? CryptoVaultError, .invalidConfiguration) }
        }
    }

    func testAnEmptyServiceIsRefused() {
        XCTAssertThrowsError(try CryptoVaultKeychainManager(service: "").load(account: "a")) {
            XCTAssertEqual($0 as? CryptoVaultError, .invalidConfiguration)
        }
    }

    /// Needs a host with a Keychain entitlement. `swift test` has none, so the
    /// test is skipped there.
    func testSaveLoadDelete() throws {
        let account = "cryptovault.tests.\(UUID().uuidString)"
        do {
            try store.save(Data([1, 2]), account: account)
        } catch CryptoVaultError.storageFailed {
            throw XCTSkip("this test host has no Keychain entitlement")
        }
        defer { try? store.delete(account: account) }

        XCTAssertEqual(try store.load(account: account), Data([1, 2]))
        XCTAssertThrowsError(try store.save(Data([3]), account: account)) {
            XCTAssertEqual($0 as? CryptoVaultError, .keyAlreadyExists)
        }

        // Another service neither sees nor deletes the item.
        let other = CryptoVaultKeychainManager(service: "cryptovault.tests.other")
        XCTAssertNil(try other.load(account: account))
        try other.delete(account: account)
        XCTAssertEqual(try store.load(account: account), Data([1, 2]))

        try store.delete(account: account)
        XCTAssertNil(try store.load(account: account))
        XCTAssertNoThrow(try store.delete(account: account))
    }
}
