import CryptoKit
import XCTest

@testable import CryptoVault

final class Ed25519SignerTests: XCTestCase {
    private struct SignatureVector: Decodable {
        let name, seed, publicKey, message, signature: String
    }

    private struct VectorFile: Decodable {
        let signatures: [SignatureVector]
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

        XCTAssertEqual(result.count, 64)
        XCTAssertTrue(Ed25519Verification.isValid(signature: result, message: message, publicKey: info.publicKey))
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: info.publicKey)
        XCTAssertTrue(publicKey.isValidSignature(result, for: message))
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
            XCTAssertTrue(Ed25519Verification.isValid(signature: result, message: message, publicKey: info.publicKey))
        }
    }

    func testSignatureDoesNotVerifyForAnotherMessageOrKey() throws {
        let signer = try makeSigner()
        let one = try signer.generateKey(keyID: 1)
        let two = try signer.generateKey(keyID: 2)
        let result = try signer.sign(Data("a".utf8), keyID: 1)

        XCTAssertFalse(Ed25519Verification.isValid(signature: result, message: Data("b".utf8), publicKey: one.publicKey))
        XCTAssertFalse(Ed25519Verification.isValid(signature: result, message: Data("a".utf8), publicKey: two.publicKey))
    }

    /// The signer returns the raw signature only: no header, key ID or label.
    func testSignReturnsTheRawSignatureOnly() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey(keyID: 0x0102_0304)
        let message = Data("x".utf8)
        let signature = try signer.sign(message, keyID: 0x0102_0304)

        XCTAssertEqual(signature.count, 64)
        XCTAssertTrue(Ed25519Verification.isValid(signature: signature, message: message, publicKey: info.publicKey))
    }

    /// The signer signs the caller's bytes unchanged: a signature over `message`
    /// does not verify for the message with anything added.
    func testSignsTheCallerBytesUnchanged() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey(keyID: 1)
        let message = Data([0x01, 0x02, 0x03])
        let signature = try signer.sign(message, keyID: 1)

        XCTAssertFalse(Ed25519Verification.isValid(signature: signature, message: Data([0x01]) + message, publicKey: info.publicKey))
        XCTAssertFalse(Ed25519Verification.isValid(signature: signature, message: message + Data([0x00]), publicKey: info.publicKey))
    }

    func testEmptyMessageCanBeSigned() throws {
        let signer = try makeSigner()
        _ = try signer.generateKey(keyID: 1)
        XCTAssertEqual(try signer.sign(Data(), keyID: 1).count, 64)
    }

    func testOversizedMessageIsRejected() throws {
        let signer = try makeSigner()
        _ = try signer.generateKey(keyID: 1)
        XCTAssertThrowsError(try signer.sign(Data(count: Ed25519Signer.maximumMessageByteCount + 1), keyID: 1)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .messageTooLarge)
        }
        XCTAssertNoThrow(try signer.sign(Data(count: Ed25519Signer.maximumMessageByteCount), keyID: 1))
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
                Ed25519Verification.isValid(signature: result, message: message, publicKey: publicKey),
                vector.name
            )
            XCTAssertTrue(
                Ed25519Verification.isValid(signature: Data(hex: vector.signature), message: message, publicKey: publicKey),
                vector.name
            )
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
