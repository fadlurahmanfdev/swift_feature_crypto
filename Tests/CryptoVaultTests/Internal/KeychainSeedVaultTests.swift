#if os(iOS)
import XCTest

@testable import CryptoVault

/// Runs against the real Keychain, so it needs an iOS target (the Simulator or
/// a device). The Secure Enclave path is only taken on a device: the Simulator
/// exercises the software wrapping key. `swift test` on macOS skips this file.
final class KeychainSeedVaultTests: XCTestCase {
    private let service = "com.cryptovault.tests.\(UUID().uuidString)"
    private let keyID: UInt32 = 41

    override func tearDown() {
        try? KeychainSeedVault(service: service).remove(keyID: keyID)
        try? KeychainSeedVault(service: service).remove(keyID: keyID + 1)
        super.tearDown()
    }

    func testSignerEndToEndWithTheKeychain() throws {
        let signer = try Ed25519Signer(configuration: Ed25519Configuration(service: service))

        let info = try signer.generateKey(keyID: keyID)
        XCTAssertEqual(info.publicKey.count, 32)
        XCTAssertEqual(try signer.keyInfo(keyID: keyID), info)

        let message = Data("keychain round trip".utf8)
        let result = try signer.sign(message, keyID: keyID)
        XCTAssertTrue(Ed25519Verification.isValid(signature: result.signature, message: message, publicKey: info.publicKey))

        XCTAssertThrowsError(try signer.generateKey(keyID: keyID)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyAlreadyExists)
        }

        try signer.deleteKey(keyID: keyID)
        XCTAssertNil(try signer.keyInfo(keyID: keyID))
        XCTAssertThrowsError(try signer.sign(message, keyID: keyID)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testTheStoredRecordDoesNotContainTheSeed() throws {
        let vault = KeychainSeedVault(service: service)
        let seed = Data((0..<32).map { UInt8($0 &+ 100) })
        let record = try vault.create(seed: seed, publicKey: Data(repeating: 1, count: 32), keyID: keyID, requireHardware: false)

        XCTAssertNil(record.encoded.range(of: seed), "the seed must be stored wrapped only")
        XCTAssertEqual(try vault.seed(for: keyID), seed)
    }

    func testALostWrappingKeyMakesTheKeyUnavailable() throws {
        let signer = try Ed25519Signer(configuration: Ed25519Configuration(service: service))
        _ = try signer.generateKey(keyID: keyID + 1)

        try SecKeyWrapping.deleteKey(tag: Data("\(service).ed25519.\(keyID + 1).wrap".utf8))

        XCTAssertThrowsError(try signer.sign(Data("x".utf8), keyID: keyID + 1)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testRequireHardwareFailsOnTheSimulator() throws {
        #if targetEnvironment(simulator)
        let signer = try Ed25519Signer(configuration: Ed25519Configuration(service: service, requireHardware: true))
        XCTAssertThrowsError(try signer.generateKey(keyID: keyID)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .hardwareUnavailable)
        }
        XCTAssertNil(try signer.keyInfo(keyID: keyID), "a failed create leaves nothing behind")
        #else
        throw XCTSkip("Simulator only")
        #endif
    }
}
#endif
