#if os(iOS)
import XCTest

@testable import CryptoVault

/// Runs against the real Keychain, so it needs an iOS target (the Simulator or
/// a device). The Secure Enclave path is only taken on a device: the Simulator
/// exercises the software wrapping key. `swift test` on macOS skips this file.
final class KeychainRSAKeyVaultTests: XCTestCase {
    private let service = "com.cryptovault.tests.\(UUID().uuidString)"

    override func tearDown() {
        try? KeychainRSAKeyVault(service: service, purpose: .signing).remove()
        try? KeychainRSAKeyVault(service: service, purpose: .unwrapping).remove()
        super.tearDown()
    }

    private var configuration: RSAKeyConfiguration {
        RSATestSupport.configuration(service: service)
    }

    func testSignerEndToEndWithTheKeychain() throws {
        let signer = try RSASigner(configuration: configuration, maximumMessageByteCount: 1_024)
        let info = try signer.generateKey()
        XCTAssertEqual(try signer.keyInfo(), info)

        let message = Data("keychain round trip".utf8)
        try RSAVerifier.verify(
            try signer.sign(message), for: message, publicKey: info.publicKey, encoding: .subjectPublicKeyInfo
        )

        XCTAssertThrowsError(try signer.generateKey()) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyAlreadyExists)
        }
        try signer.deleteKey()
        XCTAssertNil(try signer.keyInfo())
    }

    func testUnwrappingKeyEndToEndWithTheKeychain() throws {
        let key = try RSAUnwrappingKey(configuration: configuration)
        let info = try key.generateKey()
        let aesKey = AESGCMCipher.generateKey()

        let wrapped = try RSAKeyWrapper.wrap(aesKey, publicKey: info.publicKey, encoding: .subjectPublicKeyInfo)
        let unwrapped = try key.unwrap(wrapped)

        XCTAssertEqual(unwrapped.withUnsafeBytes { Data($0) }, aesKey.withUnsafeBytes { Data($0) })
    }

    /// One service holds a signing key and an unwrapping key in separate
    /// slots, and deleting one leaves the other.
    func testTheSigningKeyAndTheUnwrappingKeyShareAServiceWithoutSharingAKey() throws {
        let signer = try RSASigner(configuration: configuration, maximumMessageByteCount: 1_024)
        let unwrapping = try RSAUnwrappingKey(configuration: configuration)

        let signingInfo = try signer.generateKey()
        let unwrappingInfo = try unwrapping.generateKey()
        XCTAssertNotEqual(signingInfo.publicKey, unwrappingInfo.publicKey)

        try signer.deleteKey()
        XCTAssertNil(try signer.keyInfo())
        XCTAssertEqual(try unwrapping.keyInfo(), unwrappingInfo)
    }

    func testTheStoredRecordDoesNotContainThePrivateKey() throws {
        let vault = KeychainRSAKeyVault(service: service, purpose: .signing)
        let pair = try RSASuite.generateKeyPair(policy: .require3072)
        let record = try vault.create(
            privateKey: pair.privateKey, publicKey: pair.publicKey.pkcs1, requireHardware: false, authentication: .none
        )

        XCTAssertNil(record.encoded.range(of: pair.privateKey), "the private key must be stored wrapped only")
        XCTAssertEqual(try vault.privateKey(), pair.privateKey)
    }

    func testALostWrappingKeyMakesTheKeyUnavailable() throws {
        let signer = try RSASigner(configuration: configuration, maximumMessageByteCount: 1_024)
        _ = try signer.generateKey()

        try SecKeyWrapping.deleteKey(tag: Data("\(service).rsa-signing.wrap".utf8))

        XCTAssertThrowsError(try signer.sign(Data("x".utf8))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testRequireHardwareFailsOnTheSimulator() throws {
        #if targetEnvironment(simulator)
        let configuration = RSAKeyConfiguration(
            service: service, requireHardware: true, userAuthentication: .none,
            modulus: .require3072, publicKeyEncoding: .subjectPublicKeyInfo
        )
        let signer = try RSASigner(configuration: configuration, maximumMessageByteCount: 1_024)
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
