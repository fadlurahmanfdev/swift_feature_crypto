import CryptoKit
import XCTest

@testable import CryptoVault

final class RSAUnwrappingKeyTests: XCTestCase {
    private func bytes(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    // MARK: - Keys

    func testGenerateKeyReportsThePublicFacts() throws {
        let key = try RSATestSupport.unwrappingKey()
        let info = try key.generateKey()

        XCTAssertEqual(info.modulusBitCount, 3072)
        XCTAssertEqual(info.protection, .software)
        XCTAssertNotNil(RSAKeyCodec.publicKey(from: info.publicKey, encoding: .subjectPublicKeyInfo))
        XCTAssertEqual(try key.keyInfo(), info)
    }

    func testThePublicKeyComesInTheConfiguredEncoding() throws {
        let pkcs1 = try RSATestSupport.unwrappingKey(encoding: .pkcs1).generateKey()
        XCTAssertNotNil(RSAKeyCodec.publicKey(from: pkcs1.publicKey, encoding: .pkcs1))
        XCTAssertNil(RSAKeyCodec.publicKey(from: pkcs1.publicKey, encoding: .subjectPublicKeyInfo))
    }

    func testAKeyIsNeverOverwritten() throws {
        let key = try RSATestSupport.unwrappingKey()
        let first = try key.generateKey()

        XCTAssertThrowsError(try key.generateKey()) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyAlreadyExists)
        }
        XCTAssertEqual(try key.keyInfo(), first)
    }

    func testKeyInfoOfAMissingKeyIsNil() throws {
        XCTAssertNil(try RSATestSupport.unwrappingKey().keyInfo())
    }

    func testDeleteIsIdempotentAndRemovesTheKey() throws {
        let key = try RSATestSupport.unwrappingKey()
        _ = try key.generateKey()
        try key.deleteKey()
        try key.deleteKey()
        XCTAssertNil(try key.keyInfo())
    }

    func testInvalidConfigurationIsRejected() {
        for service in ["", String(repeating: "a", count: 129)] {
            XCTAssertThrowsError(
                try RSAUnwrappingKey(configuration: RSATestSupport.configuration(service: service), vault: InMemoryRSAKeyVault())
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .invalidConfiguration)
            }
        }
    }

    func testAUserAuthenticationLevelNeedsTheSecureEnclave() throws {
        let configuration = RSAKeyConfiguration(
            service: "test", requireHardware: false, userAuthentication: .userPresence,
            modulus: .require3072, publicKeyEncoding: .subjectPublicKeyInfo
        )
        let key = try RSAUnwrappingKey(configuration: configuration, vault: InMemoryRSAKeyVault())
        XCTAssertThrowsError(try key.generateKey()) { error in
            XCTAssertEqual(error as? CryptoVaultError, .hardwareUnavailable)
        }
        XCTAssertNil(try key.keyInfo(), "a failed create leaves nothing behind")
    }

    func testRequireHardwareFailsWithoutAnEnclave() throws {
        let configuration = RSAKeyConfiguration(
            service: "test", requireHardware: true, userAuthentication: .none,
            modulus: .require3072, publicKeyEncoding: .subjectPublicKeyInfo
        )
        let key = try RSAUnwrappingKey(configuration: configuration, vault: InMemoryRSAKeyVault())
        XCTAssertThrowsError(try key.generateKey()) { error in
            XCTAssertEqual(error as? CryptoVaultError, .hardwareUnavailable)
        }
    }

    func testAKeyWrappedByAnEnclaveKeyReportsHardwareWrapped() throws {
        let key = try RSATestSupport.unwrappingKey(vault: InMemoryRSAKeyVault(hardwareAvailable: true))
        XCTAssertEqual(try key.generateKey().protection, .hardwareWrapped)
    }

    // MARK: - Wrap and unwrap

    func testWrapThenUnwrapGivesTheSameKey() throws {
        let key = try RSATestSupport.unwrappingKey()
        let info = try key.generateKey()
        let aesKey = AESGCMCipher.generateKey()

        let wrapped = try RSAKeyWrapper.wrap(aesKey, publicKey: info.publicKey, encoding: .subjectPublicKeyInfo)

        XCTAssertEqual(wrapped.count, 384, "as long as the modulus")
        XCTAssertEqual(bytes(try key.unwrap(wrapped)), bytes(aesKey))
    }

    func testTheWrappedKeyWorksWithAESEndToEnd() throws {
        let key = try RSATestSupport.unwrappingKey()
        let info = try key.generateKey()
        let aesKey = AESGCMCipher.generateKey()
        let aad = Data("aad".utf8)

        let sealed = try AESGCMCipher.encrypt(Data("secret".utf8), using: aesKey, authenticating: aad)
        let wrapped = try RSAKeyWrapper.wrap(aesKey, publicKey: info.publicKey, encoding: .subjectPublicKeyInfo)

        let opened = try AESGCMCipher.decrypt(sealed, using: try key.unwrap(wrapped), authenticating: aad)
        XCTAssertEqual(opened, Data("secret".utf8))
    }

    func testTwoWrapsOfOneKeyDiffer() throws {
        let key = try RSATestSupport.unwrappingKey()
        let info = try key.generateKey()
        let aesKey = AESGCMCipher.generateKey()

        let a = try RSAKeyWrapper.wrap(aesKey, publicKey: info.publicKey, encoding: .subjectPublicKeyInfo)
        let b = try RSAKeyWrapper.wrap(aesKey, publicKey: info.publicKey, encoding: .subjectPublicKeyInfo)
        XCTAssertNotEqual(a, b)
        XCTAssertEqual(bytes(try key.unwrap(a)), bytes(try key.unwrap(b)))
    }

    func testAKeyThatIsNot256BitsIsNotWrapped() throws {
        let info = try RSATestSupport.unwrappingKey().generateKey()
        for size in [SymmetricKeySize.bits128, .bits192, SymmetricKeySize(bitCount: 512)] {
            XCTAssertThrowsError(
                try RSAKeyWrapper.wrap(SymmetricKey(size: size), publicKey: info.publicKey, encoding: .subjectPublicKeyInfo)
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .wrappingFailed)
            }
        }
    }

    func testAPublicKeyInTheWrongEncodingIsNotUsed() throws {
        let info = try RSATestSupport.unwrappingKey().generateKey()
        XCTAssertThrowsError(
            try RSAKeyWrapper.wrap(AESGCMCipher.generateKey(), publicKey: info.publicKey, encoding: .pkcs1)
        ) { error in
            XCTAssertEqual(error as? CryptoVaultError, .wrappingFailed)
        }
    }

    func testAWrappedKeyOfASliceIsRead() throws {
        let key = try RSATestSupport.unwrappingKey()
        let info = try key.generateKey()
        let aesKey = AESGCMCipher.generateKey()
        let wrapped = try RSAKeyWrapper.wrap(aesKey, publicKey: info.publicKey, encoding: .subjectPublicKeyInfo)

        let slice = (Data([0xFF, 0xFF]) + wrapped).dropFirst(2)
        XCTAssertEqual(bytes(try key.unwrap(slice)), bytes(aesKey))
    }

    // MARK: - Failures

    /// Every cause that comes from the input ends in the same error, so a
    /// caller cannot learn which check failed.
    func testEveryBadInputEndsInTheSameError() throws {
        let key = try RSATestSupport.unwrappingKey()
        let info = try key.generateKey()
        let other = try RSATestSupport.unwrappingKey().generateKey()
        let wrapped = try RSAKeyWrapper.wrap(AESGCMCipher.generateKey(), publicKey: info.publicKey, encoding: .subjectPublicKeyInfo)

        var changed = wrapped
        changed[changed.count / 2] ^= 0x01
        var lastByte = wrapped
        lastByte[lastByte.count - 1] ^= 0x01

        let inputs: [(String, Data)] = [
            ("empty", Data()),
            ("one byte short", wrapped.dropLast()),
            ("one byte long", wrapped + Data([0])),
            ("twice as long", wrapped + wrapped),
            ("all zero", Data(repeating: 0, count: wrapped.count)),
            ("all 0xFF, above the modulus", Data(repeating: 0xFF, count: wrapped.count)),
            ("changed middle byte", changed),
            ("changed last byte", lastByte),
            ("wrapped to another key", try RSAKeyWrapper.wrap(AESGCMCipher.generateKey(), publicKey: other.publicKey, encoding: .subjectPublicKeyInfo)),
        ]
        for (name, input) in inputs {
            XCTAssertThrowsError(try key.unwrap(input), name) { error in
                XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed, name)
            }
        }
    }

    func testUnwrapWithoutAKeyIsUnavailable() throws {
        XCTAssertThrowsError(try RSATestSupport.unwrappingKey().unwrap(Data(repeating: 1, count: 384))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testALostWrappingKeyMakesTheKeyUnavailable() throws {
        let vault = InMemoryRSAKeyVault()
        let key = try RSATestSupport.unwrappingKey(vault: vault)
        let info = try key.generateKey()
        let wrapped = try RSAKeyWrapper.wrap(AESGCMCipher.generateKey(), publicKey: info.publicKey, encoding: .subjectPublicKeyInfo)

        vault.loseWrappingKey()

        XCTAssertThrowsError(try key.unwrap(wrapped)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testARecordForAnotherPublicKeyMakesTheKeyUnavailable() throws {
        let vault = InMemoryRSAKeyVault()
        let key = try RSATestSupport.unwrappingKey(vault: vault)
        let info = try key.generateKey()
        let other = try RSATestSupport.unwrappingKey().generateKey()
        let otherPKCS1 = try XCTUnwrap(RSAKeyCodec.publicKey(from: other.publicKey, encoding: .subjectPublicKeyInfo)).pkcs1
        vault.replacePublicKey(with: otherPKCS1)

        let wrapped = try RSAKeyWrapper.wrap(AESGCMCipher.generateKey(), publicKey: info.publicKey, encoding: .subjectPublicKeyInfo)
        XCTAssertThrowsError(try key.unwrap(wrapped)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }
}
