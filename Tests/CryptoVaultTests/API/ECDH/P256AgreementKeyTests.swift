import CryptoKit
import XCTest

@testable import CryptoVault

final class P256AgreementKeyTests: XCTestCase {
    private let salt = Data("test/p256".utf8)
    private let info = Data("purpose".utf8)

    private func makeKey(
        store: InMemoryP256AgreementKeyStore = InMemoryP256AgreementKeyStore(),
        service: String = "test",
        requireHardware: Bool = false,
        publicKeyEncoding: P256PublicKeyEncoding = .x963
    ) throws -> P256AgreementKey {
        try P256AgreementKey(
            configuration: P256AgreementConfiguration(service: service, requireHardware: requireHardware, publicKeyEncoding: publicKeyEncoding),
            store: store
        )
    }

    private func bytes(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    // MARK: - Keys

    func testGenerateKeyReturnsPublicFacts() throws {
        let key = try makeKey()
        XCTAssertNil(try key.keyInfo())

        let info = try key.generateKey()
        XCTAssertEqual(info.publicKey.count, P256PublicKeyEncoding.x963.byteCount)
        XCTAssertEqual(info.publicKey.first, 0x04)
        XCTAssertEqual(info.protection, .software)
        XCTAssertEqual(try key.keyInfo(), info)
        XCTAssertNoThrow(try P256.KeyAgreement.PublicKey(x963Representation: info.publicKey))
    }

    func testTheConfiguredFormIsReturnedAndAgreesWithEitherPeerForm() throws {
        let store = InMemoryP256AgreementKeyStore()
        let spki = try makeKey(store: store, publicKeyEncoding: .subjectPublicKeyInfo)
        let info = try spki.generateKey()
        XCTAssertEqual(info.publicKey.count, 91)
        XCTAssertEqual(try spki.keyInfo(), info)
        XCTAssertNoThrow(try P256.KeyAgreement.PublicKey(derRepresentation: info.publicKey))

        // The same stored key, read through a configuration of the other form.
        let x963 = try makeKey(store: store, publicKeyEncoding: .x963)
        XCTAssertEqual(try x963.keyInfo()?.publicKey, info.publicKey.suffix(65))

        let pair = P256KeyPair(publicKeyEncoding: .x963)
        let fromKey = try spki.agree(with: pair.publicKey).deriveKey(salt: salt, info: self.info)
        let fromPair = try pair.agree(with: info.publicKey).deriveKey(salt: salt, info: self.info)
        XCTAssertEqual(bytes(fromKey), bytes(fromPair))
    }

    func testGenerateKeyNeverOverwrites() throws {
        let key = try makeKey()
        let info = try key.generateKey()
        XCTAssertThrowsError(try key.generateKey()) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyAlreadyExists)
        }
        XCTAssertEqual(try key.keyInfo(), info)
    }

    func testKeysWithDifferentStoresAreIndependent() throws {
        XCTAssertNotEqual(try makeKey().generateKey().publicKey, try makeKey().generateKey().publicKey)
    }

    func testRequireHardwareFailsWithoutAnEnclave() throws {
        XCTAssertThrowsError(try makeKey(requireHardware: true).generateKey()) { error in
            XCTAssertEqual(error as? CryptoVaultError, .hardwareUnavailable)
        }
    }

    func testBadConfigurationIsRejected() {
        for service in ["", String(repeating: "a", count: 129)] {
            XCTAssertThrowsError(try makeKey(service: service)) { error in
                XCTAssertEqual(error as? CryptoVaultError, .invalidConfiguration)
            }
        }
    }

    // MARK: - Agreement

    /// The stored key and a one-time pair reach the same keys, whichever side starts.
    func testAStoredKeyAndAOnePairAgreeBothWays() throws {
        let key = try makeKey()
        let info = try key.generateKey()

        let pair = P256KeyPair(publicKeyEncoding: .x963)
        let fromKey = try key.agree(with: pair.publicKey).deriveKey(salt: salt, info: self.info)
        let fromPair = try pair.agree(with: info.publicKey).deriveKey(salt: salt, info: self.info)
        XCTAssertEqual(bytes(fromKey), bytes(fromPair))
    }

    func testTwoStoredKeysAgreeAndTheRolesSwap() throws {
        let first = try makeKey()
        let second = try makeKey()
        let firstInfo = try first.generateKey()
        let secondInfo = try second.generateKey()

        let a = try first.agree(with: secondInfo.publicKey).deriveKey(salt: salt, info: info)
        let b = try second.agree(with: firstInfo.publicKey).deriveKey(salt: salt, info: info)
        XCTAssertEqual(bytes(a), bytes(b))
    }

    /// A stored key lives on, so it agrees many times. Each exchange uses a new peer key.
    func testAStoredKeyAgreesManyTimes() throws {
        let key = try makeKey()
        let publicKey = try key.generateKey().publicKey
        for _ in 0..<3 {
            let pair = P256KeyPair(publicKeyEncoding: .x963)
            let fromKey = try key.agree(with: pair.publicKey).deriveKey(salt: salt, info: info)
            let fromPair = try pair.agree(with: publicKey).deriveKey(salt: salt, info: info)
            XCTAssertEqual(bytes(fromKey), bytes(fromPair))
        }
    }

    func testABadPeerKeyFailsWithTheSameError() throws {
        let key = try makeKey()
        _ = try key.generateKey()
        var offCurve = P256KeyPair(publicKeyEncoding: .x963).publicKey
        offCurve[offCurve.count - 1] ^= 0x01

        for peer in [Data(), Data(repeating: 0, count: 65), offCurve, Data([0x02]) + offCurve[1..<33]] {
            XCTAssertThrowsError(try key.agree(with: peer)) { error in
                XCTAssertEqual(error as? CryptoVaultError, .keyAgreementFailed)
            }
        }
    }

    // MARK: - Lost keys

    func testAgreeingWithoutAKeyIsKeyUnavailable() throws {
        XCTAssertThrowsError(try makeKey().agree(with: P256KeyPair(publicKeyEncoding: .x963).publicKey)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testALostKeyIsKeyUnavailable() throws {
        let store = InMemoryP256AgreementKeyStore()
        let key = try makeKey(store: store)
        _ = try key.generateKey()
        store.loseKey()
        XCTAssertThrowsError(try key.agree(with: P256KeyPair(publicKeyEncoding: .x963).publicKey)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testARecordForAnotherKeyIsKeyUnavailable() throws {
        let store = InMemoryP256AgreementKeyStore()
        let key = try makeKey(store: store)
        store.installMismatchedRecord()
        XCTAssertThrowsError(try key.agree(with: P256KeyPair(publicKeyEncoding: .x963).publicKey)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testDeleteKeyIsIdempotentAndAllowsANewKey() throws {
        let key = try makeKey()
        let first = try key.generateKey()
        try key.deleteKey()
        try key.deleteKey()
        XCTAssertNil(try key.keyInfo())
        XCTAssertNotEqual(try key.generateKey().publicKey, first.publicKey)
    }

    // MARK: - Secure Enclave

    func testTheSecureEnclaveKeyAgrees() throws {
        try XCTSkipUnless(SecureEnclave.isAvailable, "needs a device with a Secure Enclave")
        let key = try makeKey(store: InMemoryP256AgreementKeyStore(hardware: true), requireHardware: true)
        let info = try key.generateKey()
        XCTAssertEqual(info.protection, .hardware)

        let pair = P256KeyPair(publicKeyEncoding: .x963)
        let fromKey = try key.agree(with: pair.publicKey).deriveKey(salt: salt, info: self.info)
        let fromPair = try pair.agree(with: info.publicKey).deriveKey(salt: salt, info: self.info)
        XCTAssertEqual(bytes(fromKey), bytes(fromPair))
    }
}
