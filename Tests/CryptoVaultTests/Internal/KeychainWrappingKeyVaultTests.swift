import XCTest

@testable import CryptoVault

final class KeychainWrappingKeyVaultTests: XCTestCase {
    /// Keys already installed are found by these tags. Renaming one orphans
    /// the key and makes its secret unrecoverable.
    func testTagsAreFixed() {
        XCTAssertEqual(KeychainWrappingKeyVault(service: "svc", name: KeychainWrappingKeyVault.ed25519Name).tag,
                       Data("svc.ed25519.wrap".utf8))
        XCTAssertEqual(KeychainWrappingKeyVault(service: "svc", name: KeychainWrappingKeyVault.ecdsaName).tag,
                       Data("svc.ecdsa-p256.wrap".utf8))
        XCTAssertEqual(KeychainWrappingKeyVault(service: "svc", name: KeychainWrappingKeyVault.ecdhP256Name).tag,
                       Data("svc.ecdh-p256.wrap".utf8))
        XCTAssertEqual(KeychainWrappingKeyVault(service: "svc", name: KeychainWrappingKeyVault.wrappingKeyName).tag,
                       Data("svc.wrapping-key.wrap".utf8))
    }
}

#if os(iOS)
/// Runs against the real Keychain, so it needs an iOS target. `swift test` on
/// macOS skips this part.
final class KeychainWrappingKeyEndToEndTests: XCTestCase {
    private let service = "com.cryptovault.tests.\(UUID().uuidString)"

    override func tearDown() {
        try? KeychainWrappingKeyVault(service: service, name: KeychainWrappingKeyVault.wrappingKeyName).remove()
        super.tearDown()
    }

    func testWrappingKeyEndToEndWithTheKeychain() throws {
        let key = try CryptoVaultECIES(configuration: CryptoVaultECIESConfiguration(
            service: service, requireHardware: false, userAuthentication: .none
        ))
        let info = try key.generateKey()
        XCTAssertEqual(info.publicKey.count, 65)
        XCTAssertEqual(try key.keyInfo(), info, "protection reads back from the key")

        let secret = Data(repeating: 4, count: 32)
        XCTAssertEqual(try key.decrypt(try key.encrypt(secret)), secret)
        XCTAssertThrowsError(try key.generateKey()) { XCTAssertEqual($0 as? CryptoVaultError, .keyAlreadyExists) }

        try key.deleteKey()
        XCTAssertNil(try key.keyInfo())
    }
}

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
