#if os(iOS)
import CryptoKit
import XCTest

@testable import CryptoVault

/// Runs against the real Keychain, so it needs an iOS target (the Simulator or
/// a device). The Secure Enclave path is only taken on a device: the Simulator
/// exercises the software key wrapped by a Keychain key. `swift test` on macOS
/// skips this file.
final class KeychainECDSAKeyStoreTests: XCTestCase {
    private let service = "com.cryptovault.tests.\(UUID().uuidString)"
    private var otherService: String { service + ".other" }
    private let format = ECDSAFormat(publicKey: .subjectPublicKeyInfo, signature: .der, twin: .acceptBoth)

    private func configuration(_ service: String, requireHardware: Bool = false) -> ECDSAConfiguration {
        ECDSAConfiguration(
            service: service, requireHardware: requireHardware, maximumMessageByteCount: 4_096, format: format
        )
    }

    override func tearDown() {
        try? KeychainECDSAKeyStore(service: service).remove()
        try? KeychainECDSAKeyStore(service: otherService).remove()
        try? KeychainSeedVault(service: service).remove()
        super.tearDown()
    }

    func testSignerEndToEndWithTheKeychain() throws {
        let signer = try ECDSASigner(configuration: configuration(service))

        let info = try signer.generateKey()
        XCTAssertEqual(info.publicKey.count, 91)
        XCTAssertEqual(try signer.keyInfo(), info)

        let message = Data("keychain round trip".utf8)
        let signature = try signer.sign(message)
        XCTAssertNoThrow(try ECDSAVerifier.verify(signature, for: message, publicKey: info.publicKey, format: format))

        XCTAssertThrowsError(try signer.generateKey()) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyAlreadyExists)
        }

        try signer.deleteKey()
        XCTAssertNil(try signer.keyInfo())
        XCTAssertThrowsError(try signer.sign(message)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    /// The service is the only name of a key: two services hold two keys.
    func testTwoServicesHoldIndependentKeys() throws {
        let first = try ECDSASigner(configuration: configuration(service))
        let second = try ECDSASigner(configuration: configuration(otherService))

        let a = try first.generateKey()
        let b = try second.generateKey()
        XCTAssertNotEqual(a.publicKey, b.publicKey)

        try first.deleteKey()
        XCTAssertNil(try first.keyInfo())
        XCTAssertEqual(try second.keyInfo(), b, "deleting one service leaves the other key alone")
    }

    /// An Ed25519 key and an ECDSA key can share one service name.
    func testAnEd25519KeyAndAnEcdsaKeyShareOneService() throws {
        let ed = try Ed25519Signer(configuration: Ed25519Configuration(service: service))
        let ec = try ECDSASigner(configuration: configuration(service))

        let edInfo = try ed.generateKey()
        let ecInfo = try ec.generateKey()
        XCTAssertEqual(try ed.keyInfo(), edInfo)
        XCTAssertEqual(try ec.keyInfo(), ecInfo)

        try ec.deleteKey()
        XCTAssertEqual(try ed.keyInfo(), edInfo, "deleting the ECDSA key leaves the Ed25519 key alone")
        XCTAssertNoThrow(try ed.sign(Data("x".utf8)))
    }

    func testASoftwareRecordDoesNotContainThePrivateScalar() throws {
        #if targetEnvironment(simulator)
        let store = KeychainECDSAKeyStore(service: service)
        let record = try store.create(requireHardware: false)

        XCTAssertEqual(record.protection, .software)
        XCTAssertEqual(record.publicKey.count, 65)
        let key = try store.signingKey()
        let scalar = (key as? P256.Signing.PrivateKey)?.rawRepresentation
        XCTAssertNotNil(scalar)
        XCTAssertNil(record.encoded.range(of: scalar ?? Data()), "the scalar must be stored wrapped only")
        #else
        throw XCTSkip("Simulator only")
        #endif
    }

    func testALostWrappingKeyMakesTheSoftwareKeyUnavailable() throws {
        #if targetEnvironment(simulator)
        let signer = try ECDSASigner(configuration: configuration(service))
        _ = try signer.generateKey()

        try SecKeyWrapping.deleteKey(tag: Data("\(service).ecdsa-p256.wrap".utf8))

        XCTAssertThrowsError(try signer.sign(Data("x".utf8))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
        #else
        throw XCTSkip("Simulator only")
        #endif
    }

    func testRequireHardwareFailsOnTheSimulator() throws {
        #if targetEnvironment(simulator)
        let signer = try ECDSASigner(configuration: configuration(service, requireHardware: true))
        XCTAssertThrowsError(try signer.generateKey()) { error in
            XCTAssertEqual(error as? CryptoVaultError, .hardwareUnavailable)
        }
        XCTAssertNil(try signer.keyInfo(), "a failed create leaves nothing behind")
        #else
        throw XCTSkip("Simulator only")
        #endif
    }
}
#endif
