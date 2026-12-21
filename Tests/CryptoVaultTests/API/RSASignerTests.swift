import XCTest

@testable import CryptoVault

final class RSASignerTests: XCTestCase {
    private func makeSigner(
        vault: InMemoryRSAKeyVault = InMemoryRSAKeyVault(),
        maximumMessageByteCount: Int = 4_096
    ) throws -> RSASigner {
        try RSATestSupport.signer(vault: vault, maximumMessageByteCount: maximumMessageByteCount)
    }

    private func verify(_ signature: Data, _ message: Data, _ info: RSAKeyInfo) throws {
        try RSAVerifier.verify(signature, for: message, publicKey: info.publicKey, encoding: .subjectPublicKeyInfo)
    }

    // MARK: - Keys

    func testGenerateKeyReportsThePublicFacts() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey()

        XCTAssertEqual(info.modulusBitCount, 3072)
        XCTAssertEqual(info.protection, .software)
        XCTAssertEqual(try signer.keyInfo(), info)
    }

    func testAKeyIsNeverOverwritten() throws {
        let signer = try makeSigner()
        let first = try signer.generateKey()

        XCTAssertThrowsError(try signer.generateKey()) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyAlreadyExists)
        }
        XCTAssertEqual(try signer.keyInfo(), first)
    }

    func testInvalidConfigurationIsRejected() {
        XCTAssertThrowsError(try RSATestSupport.signer(maximumMessageByteCount: 0)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .invalidConfiguration)
        }
        XCTAssertThrowsError(
            try RSASigner(configuration: RSATestSupport.configuration(service: ""), maximumMessageByteCount: 1, vault: InMemoryRSAKeyVault())
        ) { error in
            XCTAssertEqual(error as? CryptoVaultError, .invalidConfiguration)
        }
    }

    // MARK: - Sign and verify

    func testSignThenVerify() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey()
        let message = Data("login message".utf8)

        let signature = try signer.sign(message)

        XCTAssertEqual(signature.count, 384, "as long as the modulus")
        try verify(signature, message, info)
    }

    /// PSS is randomized: signing again gives another valid signature, so a
    /// signature is never an ID.
    func testTwoSignaturesOfOneMessageDifferAndBothVerify() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey()
        let message = Data("same message".utf8)

        let a = try signer.sign(message)
        let b = try signer.sign(message)

        XCTAssertNotEqual(a, b)
        try verify(a, message, info)
        try verify(b, message, info)
    }

    func testTheSignerSignsTheBytesItIsGivenForASlice() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey()
        let message = Data("slice".utf8)

        let signature = try signer.sign((Data([9, 9]) + message).dropFirst(2))
        try verify(signature, message, info)
    }

    func testTheSizeLimitIsEnforced() throws {
        let signer = try makeSigner(maximumMessageByteCount: 8)
        _ = try signer.generateKey()

        _ = try signer.sign(Data(repeating: 1, count: 8))
        XCTAssertThrowsError(try signer.sign(Data(repeating: 1, count: 9))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .messageTooLarge)
        }
    }

    func testAPublicKeyInEitherEncodingVerifies() throws {
        let signer = try RSATestSupport.signer(encoding: .pkcs1)
        let info = try signer.generateKey()
        let message = Data("pkcs1".utf8)

        try RSAVerifier.verify(try signer.sign(message), for: message, publicKey: info.publicKey, encoding: .pkcs1)
        let spki = try XCTUnwrap(RSAKeyCodec.publicKey(from: info.publicKey, encoding: .pkcs1))
        try RSAVerifier.verify(
            try signer.sign(message), for: message,
            publicKey: RSAKeyCodec.encode(spki, as: .subjectPublicKeyInfo), encoding: .subjectPublicKeyInfo
        )
    }

    // MARK: - Failures

    func testEveryBadSignatureIsRejectedWithTheSameError() throws {
        let signer = try makeSigner()
        let info = try signer.generateKey()
        let other = try makeSigner().generateKey()
        let message = Data("message".utf8)
        let signature = try signer.sign(message)

        var changedSignature = signature
        changedSignature[changedSignature.count / 2] ^= 0x01
        var changedMessage = message
        changedMessage[changedMessage.count - 1] ^= 0x01

        let cases: [(String, Data, Data, RSAKeyInfo)] = [
            ("changed message byte", signature, changedMessage, info),
            ("changed signature byte", changedSignature, message, info),
            ("another key", signature, message, other),
            ("empty signature", Data(), message, info),
            ("one byte short", signature.dropLast(), message, info),
            ("one byte long", signature + Data([0]), message, info),
            ("all zero", Data(repeating: 0, count: signature.count), message, info),
            ("all 0xFF, not below the modulus", Data(repeating: 0xFF, count: signature.count), message, info),
        ]
        for (name, sig, msg, key) in cases {
            XCTAssertThrowsError(try verify(sig, msg, key), name) { error in
                XCTAssertEqual(error as? CryptoVaultError, .verificationFailed, name)
            }
        }
    }

    /// The library signs PSS only. A v1.5 signature of the same message by the
    /// same key does not verify, and a PSS signature does not verify as v1.5.
    func testPSSAndPKCS1v15DoNotCross() throws {
        let vault = InMemoryRSAKeyVault()
        let signer = try makeSigner(vault: vault)
        let info = try signer.generateKey()
        let message = Data("no fallback".utf8)

        let privateKey = try vault.privateKey()
        let v15 = try XCTUnwrap(RSATestSupport.v15Signature(message, privatePKCS1: privateKey))
        XCTAssertThrowsError(try verify(v15, message, info)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .verificationFailed)
        }

        let pss = try signer.sign(message)
        let publicKey = try XCTUnwrap(RSAKeyCodec.publicKey(from: info.publicKey, encoding: .subjectPublicKeyInfo))
        let secKey = try XCTUnwrap(RSASuite.publicKey(publicKey))
        XCTAssertFalse(SecKeyVerifySignature(secKey, .rsaSignatureMessagePKCS1v15SHA256, message as CFData, pss as CFData, nil))
    }

    func testSigningWithoutAKeyIsUnavailable() throws {
        XCTAssertThrowsError(try makeSigner().sign(Data("x".utf8))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testALostWrappingKeyMakesTheKeyUnavailable() throws {
        let vault = InMemoryRSAKeyVault()
        let signer = try makeSigner(vault: vault)
        _ = try signer.generateKey()

        vault.loseWrappingKey()

        XCTAssertThrowsError(try signer.sign(Data("x".utf8))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testARecordForAnotherPublicKeyMakesTheKeyUnavailable() throws {
        let vault = InMemoryRSAKeyVault()
        let signer = try makeSigner(vault: vault)
        _ = try signer.generateKey()
        let other = try makeSigner().generateKey()
        let otherPKCS1 = try XCTUnwrap(RSAKeyCodec.publicKey(from: other.publicKey, encoding: .subjectPublicKeyInfo)).pkcs1
        vault.replacePublicKey(with: otherPKCS1)

        XCTAssertThrowsError(try signer.sign(Data("x".utf8))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testDeleteRemovesTheKey() throws {
        let signer = try makeSigner()
        _ = try signer.generateKey()
        try signer.deleteKey()
        try signer.deleteKey()
        XCTAssertNil(try signer.keyInfo())
    }
}

/// Two parties that each hold a signing key and an unwrapping key. Each side
/// wraps to the other and each side signs for the other, so the library never
/// assumes who plays which role.
final class RSARoleSwapTests: XCTestCase {
    private struct Party {
        let signer: RSASigner
        let unwrappingKey: RSAUnwrappingKey
        let signingInfo: RSAKeyInfo
        let unwrappingInfo: RSAKeyInfo

        init() throws {
            signer = try RSATestSupport.signer()
            unwrappingKey = try RSATestSupport.unwrappingKey()
            signingInfo = try signer.generateKey()
            unwrappingInfo = try unwrappingKey.generateKey()
        }
    }

    func testEachPartyWrapsToTheOtherAndUnwraps() throws {
        let a = try Party()
        let b = try Party()

        for (from, to) in [(a, b), (b, a)] {
            _ = from
            let aesKey = AESGCMCipher.generateKey()
            let wrapped = try RSAKeyWrapper.wrap(aesKey, publicKey: to.unwrappingInfo.publicKey, encoding: .subjectPublicKeyInfo)
            let unwrapped = try to.unwrappingKey.unwrap(wrapped)
            XCTAssertEqual(
                unwrapped.withUnsafeBytes { Data($0) }, aesKey.withUnsafeBytes { Data($0) }
            )
        }
    }

    func testEachPartySignsAndTheOtherVerifies() throws {
        let a = try Party()
        let b = try Party()

        for (signer, info) in [(a.signer, a.signingInfo), (b.signer, b.signingInfo)] {
            let message = Data("from one party to the other".utf8)
            try RSAVerifier.verify(
                try signer.sign(message), for: message, publicKey: info.publicKey, encoding: .subjectPublicKeyInfo
            )
        }
    }

    /// One RSA key never does both jobs: the signing key and the unwrapping key
    /// of one party are different keys.
    func testTheSigningKeyAndTheUnwrappingKeyDiffer() throws {
        let party = try Party()
        XCTAssertNotEqual(party.signingInfo.publicKey, party.unwrappingInfo.publicKey)
    }
}
