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
        requireHardware: Bool = false,
        maximumMessageByteCount: Int = Ed25519Configuration.defaultMaximumMessageByteCount
    ) throws -> Ed25519Signer {
        try Ed25519Signer(
            configuration: Ed25519Configuration(
                service: "test",
                requireHardware: requireHardware,
                maximumMessageByteCount: maximumMessageByteCount
            ),
            vault: vault
        )
    }

    // MARK: - Keys

    func testGenerateKeyReturnsPublicFacts() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey()

        XCTAssertEqual(info.publicKey.count, 32)
        XCTAssertEqual(info.protection, .software)
        XCTAssertEqual(try signer.keyInfo(), info)
    }

    /// One signer holds one key. Another service (another vault) is another key.
    func testSignersWithDifferentServicesHoldIndependentKeys() throws {
        let a = try makeSigner().generateKey()
        let b = try makeSigner().generateKey()
        XCTAssertNotEqual(a.publicKey, b.publicKey)
    }

    func testAKeyIsNeverOverwritten() throws {
        let signer = try makeSigner()
        let first = try signer.generateKey()

        XCTAssertThrowsError(try signer.generateKey()) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyAlreadyExists)
        }
        XCTAssertEqual(try signer.keyInfo(), first)
    }

    func testKeyInfoOfAMissingKeyIsNil() throws {
        XCTAssertNil(try makeSigner().keyInfo())
    }

    func testDeleteKeyIsIdempotentAndMakesANewEnrollmentPossible() throws {
        let signer = try makeSigner()
        let first = try signer.generateKey()

        try signer.deleteKey()
        try signer.deleteKey()
        XCTAssertNil(try signer.keyInfo())

        let second = try signer.generateKey()
        XCTAssertNotEqual(first.publicKey, second.publicKey)
    }

    func testHardwareProtectionIsReportedWhenAvailable() throws {
        let signer = try makeSigner(vault: InMemorySeedVault(hardwareAvailable: true))
        XCTAssertEqual(try signer.generateKey().protection, .hardwareWrapped)
    }

    func testRequireHardwareFailsWithoutHardware() throws {
        let signer = try makeSigner(requireHardware: true)
        XCTAssertThrowsError(try signer.generateKey()) { error in
            XCTAssertEqual(error as? CryptoVaultError, .hardwareUnavailable)
        }
        XCTAssertNil(try signer.keyInfo())
    }

    func testInvalidConfigurationIsRejectedEarly() {
        let invalid = [
            Ed25519Configuration(service: ""),
            Ed25519Configuration(service: String(repeating: "a", count: 129)),
            Ed25519Configuration(maximumMessageByteCount: 0),
            Ed25519Configuration(maximumMessageByteCount: -1),
        ]
        for configuration in invalid {
            XCTAssertThrowsError(try Ed25519Signer(configuration: configuration)) { error in
                XCTAssertEqual(error as? CryptoVaultError, .invalidConfiguration)
            }
        }
    }

    // MARK: - Signing

    func testSignatureVerifiesWithTheStrictProfileAndWithCryptoKit() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey()
        let message = Data("exact bytes".utf8)

        let result = try signer.sign(message)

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
        let info = try signer.generateKey()
        let message = Data("same message".utf8)

        for _ in 0..<5 {
            let result = try signer.sign(message)
            XCTAssertTrue(Ed25519Verification.isValid(signature: result, message: message, publicKey: info.publicKey))
        }
    }

    func testSignatureDoesNotVerifyForAnotherMessageOrKey() throws {
        let signer = try makeSigner()
        let one = try signer.generateKey()
        let two = try makeSigner().generateKey()
        let result = try signer.sign(Data("a".utf8))

        XCTAssertFalse(Ed25519Verification.isValid(signature: result, message: Data("b".utf8), publicKey: one.publicKey))
        XCTAssertFalse(Ed25519Verification.isValid(signature: result, message: Data("a".utf8), publicKey: two.publicKey))
    }

    /// The signer returns the raw signature only: no header, key ID or label.
    func testSignReturnsTheRawSignatureOnly() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey()
        let message = Data("x".utf8)
        let signature = try signer.sign(message)

        XCTAssertEqual(signature.count, 64)
        XCTAssertTrue(Ed25519Verification.isValid(signature: signature, message: message, publicKey: info.publicKey))
    }

    /// The signer signs the caller's bytes unchanged: a signature over `message`
    /// does not verify for the message with anything added.
    func testSignsTheCallerBytesUnchanged() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey()
        let message = Data([0x01, 0x02, 0x03])
        let signature = try signer.sign(message)

        XCTAssertFalse(Ed25519Verification.isValid(signature: signature, message: Data([0x01]) + message, publicKey: info.publicKey))
        XCTAssertFalse(Ed25519Verification.isValid(signature: signature, message: message + Data([0x00]), publicKey: info.publicKey))
    }

    func testEmptyMessageCanBeSigned() throws {
        let signer = try makeSigner()
        _ = try signer.generateKey()
        XCTAssertEqual(try signer.sign(Data()).count, 64)
    }

    func testTheDefaultSizeLimitIsEnforcedAtTheBoundary() throws {
        let limit = Ed25519Configuration.defaultMaximumMessageByteCount
        let signer = try makeSigner()
        _ = try signer.generateKey()
        XCTAssertThrowsError(try signer.sign(Data(count: limit + 1))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .messageTooLarge)
        }
        XCTAssertNoThrow(try signer.sign(Data(count: limit)))
    }

    /// The app sets the limit. The library only enforces it.
    func testACustomSizeLimitIsEnforcedAtTheBoundary() throws {
        let signer = try makeSigner(maximumMessageByteCount: 16)
        _ = try signer.generateKey()
        XCTAssertThrowsError(try signer.sign(Data(count: 17))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .messageTooLarge)
        }
        XCTAssertNoThrow(try signer.sign(Data(count: 16)))
    }

    // MARK: - Failure and key loss

    func testSigningWithAnUnknownKeyFails() throws {
        XCTAssertThrowsError(try makeSigner().sign(Data("x".utf8))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testSigningAfterDeleteFails() throws {
        let signer = try makeSigner()
        _ = try signer.generateKey()
        try signer.deleteKey()
        XCTAssertThrowsError(try signer.sign(Data("x".utf8))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    /// A lost or invalidated wrapping key makes the seed unrecoverable.
    func testALostWrappingKeyMakesTheKeyUnavailable() throws {
        let vault = InMemorySeedVault()
        let signer = try makeSigner(vault: vault)
        _ = try signer.generateKey()

        vault.loseWrappingKey()

        XCTAssertThrowsError(try signer.sign(Data("x".utf8))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
        XCTAssertNotNil(try signer.keyInfo(), "the public facts stay readable so the app can re-register")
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
                requireHardware: false
            )
            let signer = try makeSigner(vault: vault)

            let message = Data(hex: vector.message)
            let publicKey = Data(hex: vector.publicKey)

            let result = try signer.sign(message)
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
            requireHardware: false
        )
        XCTAssertThrowsError(try makeSigner(vault: vault).sign(Data("x".utf8))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }
}
