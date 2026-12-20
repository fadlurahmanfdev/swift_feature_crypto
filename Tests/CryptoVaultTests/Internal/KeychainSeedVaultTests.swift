#if os(iOS)
import XCTest

@testable import CryptoVault

/// Runs against the real Keychain, so it needs an iOS target (the Simulator or
/// a device). The Secure Enclave path is only taken on a device: the Simulator
/// exercises the software wrapping key. `swift test` on macOS skips this file.
final class KeychainSeedVaultTests: XCTestCase {
    private let service = "com.cryptovault.tests.\(UUID().uuidString)"
    private var otherService: String { service + ".other" }

    override func tearDown() {
        try? KeychainSeedVault(service: service).remove()
        try? KeychainSeedVault(service: otherService).remove()
        super.tearDown()
    }

    func testSignerEndToEndWithTheKeychain() throws {
        let signer = try Ed25519Signer(configuration: Ed25519Configuration(service: service))

        let info = try signer.generateKey()
        XCTAssertEqual(info.publicKey.count, 32)
        XCTAssertEqual(try signer.keyInfo(), info)

        let message = Data("keychain round trip".utf8)
        let signature = try signer.sign(message)
        XCTAssertTrue(Ed25519Verification.isValid(signature: signature, message: message, publicKey: info.publicKey))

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
        let first = try Ed25519Signer(configuration: Ed25519Configuration(service: service))
        let second = try Ed25519Signer(configuration: Ed25519Configuration(service: otherService))

        let a = try first.generateKey()
        let b = try second.generateKey()
        XCTAssertNotEqual(a.publicKey, b.publicKey)

        try first.deleteKey()
        XCTAssertNil(try first.keyInfo())
        XCTAssertEqual(try second.keyInfo(), b, "deleting one service leaves the other key alone")
    }

    func testTheStoredRecordDoesNotContainTheSeed() throws {
        let vault = KeychainSeedVault(service: service)
        let seed = Data((0..<32).map { UInt8($0 &+ 100) })
        let record = try vault.create(seed: seed, publicKey: Data(repeating: 1, count: 32), requireHardware: false)

        XCTAssertNil(record.encoded.range(of: seed), "the seed must be stored wrapped only")
        XCTAssertEqual(try vault.seed(), seed)
    }

    func testALostWrappingKeyMakesTheKeyUnavailable() throws {
        let signer = try Ed25519Signer(configuration: Ed25519Configuration(service: service))
        _ = try signer.generateKey()

        try SecKeyWrapping.deleteKey(tag: Data("\(service).ed25519.wrap".utf8))

        XCTAssertThrowsError(try signer.sign(Data("x".utf8))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testRequireHardwareFailsOnTheSimulator() throws {
        #if targetEnvironment(simulator)
        let signer = try Ed25519Signer(configuration: Ed25519Configuration(service: service, requireHardware: true))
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
