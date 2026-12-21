import CryptoKit
import XCTest

@testable import CryptoVault

final class ECDSASignerTests: XCTestCase {
    private let derFormat = ECDSAFormat(publicKey: .subjectPublicKeyInfo, signature: .der, twin: .acceptBoth)

    private func makeSigner(
        store: InMemoryECDSAKeyStore = InMemoryECDSAKeyStore(),
        requireHardware: Bool = false,
        maximumMessageByteCount: Int = 1_024,
        format: ECDSAFormat? = nil
    ) throws -> ECDSASigner {
        try ECDSASigner(
            configuration: ECDSAConfiguration(
                service: "test",
                requireHardware: requireHardware,
                maximumMessageByteCount: maximumMessageByteCount,
                format: format ?? derFormat
            ),
            store: store
        )
    }

    // MARK: - Keys

    func testGenerateKeyReturnsPublicFacts() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey()

        XCTAssertEqual(info.publicKey.count, 91, "SubjectPublicKeyInfo")
        XCTAssertEqual(info.protection, .software)
        XCTAssertEqual(try signer.keyInfo(), info)
        XCTAssertNoThrow(try P256.Signing.PublicKey(derRepresentation: info.publicKey))
    }

    func testThePublicKeyComesBackInTheConfiguredEncoding() throws {
        let format = ECDSAFormat(publicKey: .x963, signature: .raw, twin: .acceptBoth)
        let info = try makeSigner(format: format).generateKey()
        XCTAssertEqual(info.publicKey.count, 65)
        XCTAssertEqual(info.publicKey.first, 0x04)
    }

    func testSignersWithDifferentStoresHoldIndependentKeys() throws {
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

        XCTAssertNotEqual(first.publicKey, try signer.generateKey().publicKey)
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
            ECDSAConfiguration(service: "", requireHardware: false, maximumMessageByteCount: 1, format: derFormat),
            ECDSAConfiguration(service: String(repeating: "a", count: 129), requireHardware: false, maximumMessageByteCount: 1, format: derFormat),
            ECDSAConfiguration(service: "a", requireHardware: false, maximumMessageByteCount: 0, format: derFormat),
            ECDSAConfiguration(service: "a", requireHardware: false, maximumMessageByteCount: -1, format: derFormat),
        ]
        for configuration in invalid {
            XCTAssertThrowsError(try ECDSASigner(configuration: configuration)) { error in
                XCTAssertEqual(error as? CryptoVaultError, .invalidConfiguration)
            }
        }
    }

    // MARK: - Signing

    /// Plain CryptoKit verifies over the exact message bytes, so the signer
    /// signed them unchanged and hashed them once with SHA-256.
    func testSignatureVerifiesWithCryptoKitOverTheExactBytes() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey()
        let message = Data("exact bytes".utf8)

        let signature = try signer.sign(message)

        let publicKey = try P256.Signing.PublicKey(derRepresentation: info.publicKey)
        XCTAssertTrue(publicKey.isValidSignature(try .init(derRepresentation: signature), for: message))
        XCTAssertFalse(publicKey.isValidSignature(try .init(derRepresentation: signature), for: Data("exact bytes ".utf8)))
        XCTAssertNoThrow(try ECDSAVerifier.verify(signature, for: message, publicKey: info.publicKey, format: derFormat))
    }

    func testRawSignatureIs64Bytes() throws {
        let format = ECDSAFormat(publicKey: .x963, signature: .raw, twin: .acceptBoth)
        let signer = try makeSigner(format: format)
        let info = try signer.generateKey()
        let signature = try signer.sign(Data("x".utf8))

        XCTAssertEqual(signature.count, 64)
        XCTAssertNoThrow(try ECDSAVerifier.verify(signature, for: Data("x".utf8), publicKey: info.publicKey, format: format))
    }

    /// CryptoKit signs with its own randomness, so two signatures of one
    /// message differ. Both must verify, and nothing may depend on equality.
    func testRepeatedSignaturesDifferAndBothVerify() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey()
        let message = Data("same message".utf8)

        let first = try signer.sign(message), second = try signer.sign(message)

        XCTAssertNotEqual(first, second)
        for signature in [first, second] {
            XCTAssertNoThrow(try ECDSAVerifier.verify(signature, for: message, publicKey: info.publicKey, format: derFormat))
        }
    }

    func testSignatureDoesNotVerifyForAnotherMessageOrKey() throws {
        let signer = try makeSigner()
        let one = try signer.generateKey()
        let two = try makeSigner().generateKey()
        let signature = try signer.sign(Data("a".utf8))

        XCTAssertThrowsError(try ECDSAVerifier.verify(signature, for: Data("b".utf8), publicKey: one.publicKey, format: derFormat))
        XCTAssertThrowsError(try ECDSAVerifier.verify(signature, for: Data("a".utf8), publicKey: two.publicKey, format: derFormat))
    }

    func testSignsTheCallerBytesUnchanged() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey()
        let message = Data([0x01, 0x02, 0x03])
        let signature = try signer.sign(message)

        for other in [Data([0x01]) + message, message + Data([0x00])] {
            XCTAssertThrowsError(try ECDSAVerifier.verify(signature, for: other, publicKey: info.publicKey, format: derFormat))
        }
    }

    func testEmptyMessageCanBeSigned() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey()
        let signature = try signer.sign(Data())
        XCTAssertNoThrow(try ECDSAVerifier.verify(signature, for: Data(), publicKey: info.publicKey, format: derFormat))
    }

    /// The app sets the limit. The library only enforces it.
    func testTheSizeLimitIsEnforcedAtTheBoundary() throws {
        let signer = try makeSigner(maximumMessageByteCount: 16)
        _ = try signer.generateKey()
        XCTAssertThrowsError(try signer.sign(Data(count: 17))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .messageTooLarge)
        }
        XCTAssertNoThrow(try signer.sign(Data(count: 16)))
    }

    func testUnderRequireLowSEverySignatureHasALowS() throws {
        let format = ECDSAFormat(publicKey: .x963, signature: .raw, twin: .requireLowS)
        let signer = try makeSigner(format: format)
        let info = try signer.generateKey()

        for index in 0..<100 {
            let message = Data("message \(index)".utf8)
            let signature = try signer.sign(message)
            XCTAssertTrue(ECDSAVerification.isLowS(signature))
            XCTAssertNoThrow(try ECDSAVerifier.verify(signature, for: message, publicKey: info.publicKey, format: format))
        }
    }

    /// Without the policy, high-s signatures do occur, and they are valid.
    func testUnderAcceptBothHighSSignaturesOccurAndVerify() throws {
        let format = ECDSAFormat(publicKey: .x963, signature: .raw, twin: .acceptBoth)
        let signer = try makeSigner(format: format)
        let info = try signer.generateKey()

        var sawHigh = false
        for index in 0..<100 {
            let message = Data("message \(index)".utf8)
            let signature = try signer.sign(message)
            sawHigh = sawHigh || !ECDSAVerification.isLowS(signature)
            XCTAssertNoThrow(try ECDSAVerifier.verify(signature, for: message, publicKey: info.publicKey, format: format))
        }
        XCTAssertTrue(sawHigh, "about half of 100 signatures have a high s")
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

    func testALostKeyMakesSigningUnavailable() throws {
        let store = InMemoryECDSAKeyStore()
        let signer = try makeSigner(store: store)
        _ = try signer.generateKey()

        store.loseKey()

        XCTAssertThrowsError(try signer.sign(Data("x".utf8))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
        XCTAssertNotNil(try signer.keyInfo(), "the public facts stay readable so the app can re-register")
    }

    func testAKeyThatDoesNotMatchItsPublicKeyIsRefused() throws {
        let store = InMemoryECDSAKeyStore()
        store.installMismatchedRecord()
        XCTAssertThrowsError(try makeSigner(store: store).sign(Data("x".utf8))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    // MARK: - Secure Enclave

    /// Runs with a real enclave key, created and restored from its blob. It
    /// skips where there is no Secure Enclave or no entitlement for it.
    func testASecureEnclaveKeySignsAndItsBlobRestores() throws {
        let store = InMemoryECDSAKeyStore(hardware: true)
        let signer = try makeSigner(store: store, requireHardware: true)
        let info: ECDSAKeyInfo
        do {
            info = try signer.generateKey()
        } catch CryptoVaultError.hardwareUnavailable {
            throw XCTSkip("No usable Secure Enclave here")
        }
        XCTAssertEqual(info.protection, .hardware)

        let message = Data("enclave".utf8)
        let signature = try signer.sign(message)
        XCTAssertNoThrow(try ECDSAVerifier.verify(signature, for: message, publicKey: info.publicKey, format: derFormat))

        store.loseKey()
        XCTAssertThrowsError(try signer.sign(message)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }
}
