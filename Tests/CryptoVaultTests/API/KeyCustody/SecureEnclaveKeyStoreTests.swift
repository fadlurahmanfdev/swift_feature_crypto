import CryptoKit
import XCTest

@testable import CryptoVault

final class SecureEnclaveKeyStoreTests: XCTestCase {
    private func makeStore(
        hardware: Bool = false, requireHardware: Bool = false,
        authentication: UserAuthentication = .none, backing: InMemoryDataBacking = InMemoryDataBacking(),
        vault: InMemoryWrappingKeyVault? = nil
    ) throws -> SecureEnclaveKeyStore {
        let key = try CryptoVaultP256(
            configuration: CryptoVaultP256Configuration(
                service: "com.example.store", requireHardware: requireHardware, userAuthentication: authentication
            ),
            vault: vault ?? InMemoryWrappingKeyVault(hardwareAvailable: hardware)
        )
        return SecureEnclaveKeyStore(key: key, store: InMemoryDataStore(service: "s", backing: backing))
    }

    func testAnyBytesRoundTrip() throws {
        let store = try makeStore()
        XCTAssertNil(try store.keyInfo())

        // An AES key, an Ed25519 seed, an RSA-sized blob and an empty value are all just bytes.
        let secrets: [String: Data] = [
            "aes": AESGCMCipher.generateKey().withUnsafeBytes { Data($0) },
            "ed25519": Curve25519.Signing.PrivateKey().rawRepresentation,
            "rsa": Data((0..<1_200).map { UInt8(truncatingIfNeeded: $0) }),
            "empty": Data(),
        ]
        for (account, secret) in secrets {
            try store.save(secret, account: account)
            XCTAssertEqual(try store.load(account: account), secret, account)
        }
        XCTAssertEqual(try store.keyInfo()?.publicKey.count, 65, "one enclave key for all accounts")
    }

    func testTheStoredBytesAreNotThePlainSecret() throws {
        let backing = InMemoryDataBacking()
        let store = try makeStore(backing: backing)
        let secret = Data(repeating: 9, count: 32)
        try store.save(secret, account: "a")
        let raw = try XCTUnwrap(InMemoryDataStore(service: "s", backing: backing).load(account: "a"))
        XCTAssertEqual(raw.count, 65 + 32 + 16)
        XCTAssertNil(raw.range(of: secret))
    }

    func testMissingAccountIsNilAndDeleteIsIdempotent() throws {
        let store = try makeStore()
        XCTAssertNil(try store.load(account: "none"))
        XCTAssertNoThrow(try store.delete(account: "none"))
        try store.save(Data([1]), account: "a")
        try store.delete(account: "a")
        XCTAssertNil(try store.load(account: "a"))
        XCTAssertNoThrow(try store.save(Data([2]), account: "a"), "delete frees the account")
    }

    func testSaveNeverOverwrites() throws {
        let store = try makeStore()
        try store.save(Data([1]), account: "a")
        XCTAssertThrowsError(try store.save(Data([2]), account: "a")) {
            XCTAssertEqual($0 as? CryptoVaultError, .keyAlreadyExists)
        }
        XCTAssertEqual(try store.load(account: "a"), Data([1]))
    }

    func testLostKeyAndChangedBytesAreKeyUnavailable() throws {
        let backing = InMemoryDataBacking()
        let store = try makeStore(backing: backing)
        try store.save(Data(repeating: 1, count: 32), account: "a")

        var changed = try XCTUnwrap(InMemoryDataStore(service: "s", backing: backing).load(account: "a"))
        changed[changed.count - 1] ^= 1
        try InMemoryDataStore(service: "s", backing: backing).delete(account: "a")
        try InMemoryDataStore(service: "s", backing: backing).save(changed, account: "a")
        XCTAssertThrowsError(try store.load(account: "a")) { XCTAssertEqual($0 as? CryptoVaultError, .keyUnavailable) }

        try store.deleteKey()
        try InMemoryDataStore(service: "s", backing: backing).delete(account: "a")
        try store.save(Data([1]), account: "b")
        XCTAssertNotNil(try store.load(account: "b"), "a new enclave key is made on the next save")
    }

    func testHardwarePolicy() throws {
        XCTAssertThrowsError(try makeStore(requireHardware: true).save(Data([1]), account: "a")) {
            XCTAssertEqual($0 as? CryptoVaultError, .hardwareUnavailable)
        }
        XCTAssertThrowsError(try makeStore(authentication: .userPresence).save(Data([1]), account: "a")) {
            XCTAssertEqual($0 as? CryptoVaultError, .hardwareUnavailable)
        }
        let enclave = try makeStore(hardware: true, requireHardware: true, authentication: .userPresence)
        try enclave.save(Data([1]), account: "a")
        XCTAssertEqual(try enclave.keyInfo()?.protection, .hardware)
        let software = try makeStore()
        try software.save(Data([1]), account: "a")
        XCTAssertEqual(try software.keyInfo()?.protection, KeyProtection.software)
    }

    /// Any party can encrypt to the store's public key with `P256Encryptor`, and
    /// the holder loads it. The roles swap, and the other store cannot open it.
    func testRolesSwap() throws {
        let backingA = InMemoryDataBacking(), backingB = InMemoryDataBacking()
        let a = try makeStore(backing: backingA), b = try makeStore(backing: backingB)
        try a.save(Data([1]), account: "x"); try b.save(Data([2]), account: "x")
        let secret = Data(repeating: 7, count: 32)

        try InMemoryDataStore(service: "s", backing: backingA).save(
            try P256Encryptor.encrypt(secret, publicKey: try XCTUnwrap(a.keyInfo()).publicKey), account: "y")
        try InMemoryDataStore(service: "s", backing: backingB).save(
            try P256Encryptor.encrypt(secret, publicKey: try XCTUnwrap(b.keyInfo()).publicKey), account: "y")
        XCTAssertEqual(try a.load(account: "y"), secret)
        XCTAssertEqual(try b.load(account: "y"), secret)

        let toA = try XCTUnwrap(InMemoryDataStore(service: "s", backing: backingA).load(account: "y"))
        try InMemoryDataStore(service: "s", backing: backingB).save(toA, account: "z")
        XCTAssertThrowsError(try b.load(account: "z")) { XCTAssertEqual($0 as? CryptoVaultError, .keyUnavailable) }
    }

    func testServiceIsValidated() {
        for service in ["", String(repeating: "a", count: 129)] {
            XCTAssertThrowsError(try SecureEnclaveKeyStore(configuration: SecureEnclaveKeyStoreConfiguration(
                service: service, requireHardware: false, userAuthentication: .none, accessibility: .whenUnlockedThisDeviceOnly
            ))) { XCTAssertEqual($0 as? CryptoVaultError, .invalidConfiguration) }
        }
    }
}
