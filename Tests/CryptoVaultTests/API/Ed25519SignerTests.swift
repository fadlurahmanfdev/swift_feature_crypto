import CryptoKit
import XCTest

@testable import CryptoVault

final class Ed25519SignerTests: XCTestCase {
    private struct SignatureVector: Decodable {
        let name, seed, publicKey, message, signature: String
    }

    private struct PayloadVector: Decodable {
        let name, signature, payload: String
        let keyID: UInt32
    }

    private struct VectorFile: Decodable {
        let signatures: [SignatureVector]
        let payloads: [PayloadVector]
    }

    private func makeSigner(
        vault: InMemorySeedVault = InMemorySeedVault(),
        requireHardware: Bool = false
    ) throws -> Ed25519Signer {
        try Ed25519Signer(
            configuration: Ed25519Configuration(service: "test", requireHardware: requireHardware),
            vault: vault
        )
    }

    // MARK: - Keys

    func testGenerateKeyReturnsPublicFacts() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey(keyID: 7)

        XCTAssertEqual(info.keyID, 7)
        XCTAssertEqual(info.publicKey.count, 32)
        XCTAssertEqual(info.protection, .software)
        XCTAssertEqual(try signer.keyInfo(keyID: 7), info)
    }

    func testKeysAreIndependentAndRandom() throws {
        let signer = try makeSigner()
        let a = try signer.generateKey(keyID: 1)
        let b = try signer.generateKey(keyID: 2)
        XCTAssertNotEqual(a.publicKey, b.publicKey)
    }

    func testAKeyIsNeverOverwritten() throws {
        let signer = try makeSigner()
        let first = try signer.generateKey(keyID: 1)

        XCTAssertThrowsError(try signer.generateKey(keyID: 1)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyAlreadyExists)
        }
        XCTAssertEqual(try signer.keyInfo(keyID: 1), first)
    }

    func testKeyInfoOfAMissingKeyIsNil() throws {
        XCTAssertNil(try makeSigner().keyInfo(keyID: 99))
    }

    func testDeleteKeyIsIdempotentAndMakesANewEnrollmentPossible() throws {
        let signer = try makeSigner()
        let first = try signer.generateKey(keyID: 1)

        try signer.deleteKey(keyID: 1)
        try signer.deleteKey(keyID: 1)
        XCTAssertNil(try signer.keyInfo(keyID: 1))

        let second = try signer.generateKey(keyID: 1)
        XCTAssertNotEqual(first.publicKey, second.publicKey)
    }

    func testHardwareProtectionIsReportedWhenAvailable() throws {
        let signer = try makeSigner(vault: InMemorySeedVault(hardwareAvailable: true))
        XCTAssertEqual(try signer.generateKey(keyID: 1).protection, .hardwareWrapped)
    }

    func testRequireHardwareFailsWithoutHardware() throws {
        let signer = try makeSigner(requireHardware: true)
        XCTAssertThrowsError(try signer.generateKey(keyID: 1)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .hardwareUnavailable)
        }
        XCTAssertNil(try signer.keyInfo(keyID: 1))
    }

    func testInvalidConfigurationIsRejectedEarly() {
        for service in ["", String(repeating: "a", count: 129)] {
            XCTAssertThrowsError(try Ed25519Signer(configuration: Ed25519Configuration(service: service))) { error in
                XCTAssertEqual(error as? CryptoVaultError, .invalidConfiguration)
            }
        }
    }

    // MARK: - Signing

    func testSignatureVerifiesWithTheStrictProfileAndWithCryptoKit() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey(keyID: 5)
        let message = Data("exact bytes".utf8)

        let result = try signer.sign(message, keyID: 5)

        XCTAssertEqual(result.keyID, 5)
        XCTAssertEqual(result.signature.count, 64)
        XCTAssertTrue(Ed25519Verification.isValid(signature: result.signature, message: message, publicKey: info.publicKey))
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: info.publicKey)
        XCTAssertTrue(publicKey.isValidSignature(result.signature, for: message))
    }

    /// CryptoKit signs with its own randomness (hedged), so two signatures of
    /// one message may differ. They must both be valid, and the code must never
    /// depend on them being equal.
    func testRepeatedSignaturesAreBothValid() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey(keyID: 1)
        let message = Data("same message".utf8)

        for _ in 0..<5 {
            let result = try signer.sign(message, keyID: 1)
            XCTAssertTrue(Ed25519Verification.isValid(signature: result.signature, message: message, publicKey: info.publicKey))
        }
    }

    func testSignatureDoesNotVerifyForAnotherMessageOrKey() throws {
        let signer = try makeSigner()
        let one = try signer.generateKey(keyID: 1)
        let two = try signer.generateKey(keyID: 2)
        let result = try signer.sign(Data("a".utf8), keyID: 1)

        XCTAssertFalse(Ed25519Verification.isValid(signature: result.signature, message: Data("b".utf8), publicKey: one.publicKey))
        XCTAssertFalse(Ed25519Verification.isValid(signature: result.signature, message: Data("a".utf8), publicKey: two.publicKey))
    }

    func testPayloadLayout() throws {
        let signer = try makeSigner()
        _ = try signer.generateKey(keyID: 0x0102_0304)
        let result = try signer.sign(Data("x".utf8), keyID: 0x0102_0304)

        XCTAssertEqual(result.payload.count, 69)
        XCTAssertEqual(Array(result.payload.prefix(5)), [0x01, 0x01, 0x02, 0x03, 0x04])
        XCTAssertEqual(result.payload.suffix(64), result.signature)
    }

    func testEmptyMessageCanBeSigned() throws {
        let signer = try makeSigner()
        _ = try signer.generateKey(keyID: 1)
        XCTAssertEqual(try signer.sign(Data(), keyID: 1).signature.count, 64)
    }

    func testSignsASignedMessageBuiltByTheBuilder() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey(keyID: 3)
        let message = try SignedMessage.build(
            SignedMessageConfiguration(
                label: "test/v1/login", keyID: 3, identifier: Data("user".utf8),
                challenge: Data([9, 9, 9]), timestamp: Date(timeIntervalSince1970: 1_700_000_000)
            )
        )
        let result = try signer.sign(message, keyID: 3)
        XCTAssertTrue(Ed25519Verification.isValid(signature: result.signature, message: message, publicKey: info.publicKey))
    }

    func testOversizedMessageIsRejected() throws {
        let signer = try makeSigner()
        _ = try signer.generateKey(keyID: 1)
        XCTAssertThrowsError(try signer.sign(Data(count: SignedMessage.maximumByteCount + 1), keyID: 1)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .messageTooLarge)
        }
        XCTAssertNoThrow(try signer.sign(Data(count: SignedMessage.maximumByteCount), keyID: 1))
    }

    // MARK: - Failure and key loss

    func testSigningWithAnUnknownKeyFails() throws {
        XCTAssertThrowsError(try makeSigner().sign(Data("x".utf8), keyID: 1)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testSigningAfterDeleteFails() throws {
        let signer = try makeSigner()
        _ = try signer.generateKey(keyID: 1)
        try signer.deleteKey(keyID: 1)
        XCTAssertThrowsError(try signer.sign(Data("x".utf8), keyID: 1)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    /// A lost or invalidated wrapping key makes the seed unrecoverable.
    func testALostWrappingKeyMakesTheKeyUnavailable() throws {
        let vault = InMemorySeedVault()
        let signer = try makeSigner(vault: vault)
        _ = try signer.generateKey(keyID: 1)

        vault.loseWrappingKey(for: 1)

        XCTAssertThrowsError(try signer.sign(Data("x".utf8), keyID: 1)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
        XCTAssertNotNil(try signer.keyInfo(keyID: 1), "the public facts stay readable so the app can re-register")
    }

    // MARK: - Shared vectors

    /// The seed of each vector goes through the real wrap and unwrap path. The
    /// signer derives the public key from the seed and refuses a key whose
    /// derived public key differs from the stored one, so this also checks the
    /// derivation against OpenSSL. The new signature must verify under the
    /// vector's public key, and the OpenSSL signature must verify too.
    func testSignsTheSharedVectorsUnderTheVectorPublicKey() throws {
        let file = try VectorLoader.load("ed25519-v1", as: VectorFile.self)
        for vector in file.signatures {
            let vault = InMemorySeedVault()
            _ = try vault.create(
                seed: Data(hex: vector.seed),
                publicKey: Data(hex: vector.publicKey),
                keyID: 1,
                requireHardware: false
            )
            let signer = try makeSigner(vault: vault)

            let message = Data(hex: vector.message)
            let publicKey = Data(hex: vector.publicKey)

            let result = try signer.sign(message, keyID: 1)
            XCTAssertTrue(
                Ed25519Verification.isValid(signature: result.signature, message: message, publicKey: publicKey),
                vector.name
            )
            XCTAssertTrue(
                Ed25519Verification.isValid(signature: Data(hex: vector.signature), message: message, publicKey: publicKey),
                vector.name
            )
        }
    }

    func testPayloadMatchesTheSharedVectors() throws {
        for vector in try VectorLoader.load("ed25519-v1", as: VectorFile.self).payloads {
            let result = Ed25519Signature(keyID: vector.keyID, signature: Data(hex: vector.signature))
            XCTAssertEqual(result.payload, Data(hex: vector.payload), vector.name)
        }
    }

    func testASeedThatDoesNotMatchItsPublicKeyIsRefused() throws {
        let vault = InMemorySeedVault()
        _ = try vault.create(
            seed: Data(repeating: 1, count: 32),
            publicKey: Data(repeating: 2, count: 32),
            keyID: 1,
            requireHardware: false
        )
        XCTAssertThrowsError(try makeSigner(vault: vault).sign(Data("x".utf8), keyID: 1)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }
}
