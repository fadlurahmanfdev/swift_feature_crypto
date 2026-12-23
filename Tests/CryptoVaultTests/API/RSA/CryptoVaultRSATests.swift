import Security
import XCTest

@testable import CryptoVault

/// Runs `Vectors/rsa-v1.json` (made with OpenSSL) through the public RSA calls.
final class CryptoVaultRSATests: XCTestCase {
    private struct Key: Decodable { let name, privatePKCS1, publicPKCS1, publicSPKI: String }
    private struct Oaep: Decodable { let name, key, secret, wrapped: String }
    private struct RejectedOaep: Decodable { let name, key, wrapped: String }
    private struct Pss: Decodable { let name, key, message, signature: String }
    private struct PublicKey: Decodable { let name, publicPKCS1: String }
    private struct VectorFile: Decodable {
        let keys: [Key]
        let oaep: [Oaep]
        let rejectedOaep: [RejectedOaep]
        let pss: [Pss]
        let rejectedPss: [Pss]
        let rejectedPublicKeys: [PublicKey]
    }

    private let oaep = CryptoVaultRSAOaep()
    private let pss = CryptoVaultRSAPSS()
    private let message = Data("message".utf8)

    private func vectors() throws -> VectorFile {
        try VectorLoader.load("rsa-v1", as: VectorFile.self)
    }

    private func key(_ name: String) throws -> Key {
        try XCTUnwrap(try vectors().keys.first { $0.name == name })
    }

    private func assert(_ expected: CryptoVaultError, _ name: String = "", _ call: () throws -> Void) {
        XCTAssertThrowsError(try call(), name) { XCTAssertEqual($0 as? CryptoVaultError, expected, name) }
    }

    func testOaepVectorsDecrypt() throws {
        for vector in try vectors().oaep {
            let privateKey = Data(hex: try key(vector.key).privatePKCS1)
            XCTAssertEqual(try oaep.decrypt(Data(hex: vector.wrapped), privateKey: privateKey), Data(hex: vector.secret), vector.name)
        }
    }

    func testRejectedOaepVectorsFail() throws {
        // The "secret" entries have another plaintext length. Only a key unwrap
        // rejects those, and `decrypt` takes any length.
        for vector in try vectors().rejectedOaep where !vector.name.hasSuffix("secret") {
            let privateKey = Data(hex: try key(vector.key).privatePKCS1)
            assert(.decryptionFailed, vector.name) { _ = try oaep.decrypt(Data(hex: vector.wrapped), privateKey: privateKey) }
        }
    }

    func testPssVectorsVerify() throws {
        for vector in try vectors().pss {
            let publicKey = Data(hex: try key(vector.key).publicPKCS1)
            XCTAssertNoThrow(try CryptoVaultRSAPSS.verify(Data(hex: vector.signature), for: Data(hex: vector.message), publicKey: publicKey), vector.name)
        }
    }

    func testRejectedPssVectorsFail() throws {
        for vector in try vectors().rejectedPss {
            let publicKey = Data(hex: try key(vector.key).publicPKCS1)
            assert(.verificationFailed, vector.name) {
                try CryptoVaultRSAPSS.verify(Data(hex: vector.signature), for: Data(hex: vector.message), publicKey: publicKey)
            }
        }
    }

    func testRejectedPublicKeysAreRefused() throws {
        for vector in try vectors().rejectedPublicKeys {
            let publicKey = Data(hex: vector.publicPKCS1)
            assert(.encryptionFailed, vector.name) { _ = try CryptoVaultRSAOaep.encrypt(message, publicKey: publicKey) }
            assert(.verificationFailed, vector.name) { try CryptoVaultRSAPSS.verify(Data(count: 256), for: message, publicKey: publicKey) }
        }
    }

    func testASmallPrivateKeyIsRefused() throws {
        let small = try XCTUnwrap(RSASuite.securityGenerator(1024))
        let der = try XCTUnwrap(SecKeyCopyExternalRepresentation(small, nil) as Data?)
        assert(.signingFailed) { _ = try pss.sign(message, privateKey: der) }
        assert(.decryptionFailed) { _ = try oaep.decrypt(Data(count: 128), privateKey: der) }
        assert(.keyUnavailable) { _ = try pss.publicKey(privateKey: der) }
    }

    /// The SPKI bytes come from OpenSSL.
    func testSubjectPublicKeyInfoKeys() throws {
        for vector in try vectors().keys {
            let privateKey = Data(hex: vector.privatePKCS1)
            let spki = Data(hex: vector.publicSPKI)
            XCTAssertEqual(try pss.publicKey(privateKey: privateKey, encoding: .subjectPublicKeyInfo), spki, vector.name)
            XCTAssertEqual(try oaep.publicKey(privateKey: privateKey, encoding: .subjectPublicKeyInfo), spki, vector.name)

            let encrypted = try CryptoVaultRSAOaep.encrypt(message, publicKey: spki, encoding: .subjectPublicKeyInfo)
            XCTAssertEqual(try oaep.decrypt(encrypted, privateKey: privateKey), message, vector.name)

            let signature = try pss.sign(message, privateKey: privateKey)
            XCTAssertNoThrow(try CryptoVaultRSAPSS.verify(signature, for: message, publicKey: spki, encoding: .subjectPublicKeyInfo), vector.name)

            // The default is PKCS#1, so SPKI bytes need the option.
            assert(.encryptionFailed, vector.name) { _ = try CryptoVaultRSAOaep.encrypt(message, publicKey: spki) }
            assert(.verificationFailed, vector.name) { try CryptoVaultRSAPSS.verify(signature, for: message, publicKey: spki) }
        }
    }

    func testOaepRoundTripWithAGeneratedKey() throws {
        let pair = try oaep.generateKeyPair()
        let longest = Data(repeating: 7, count: 318)
        let encrypted = try CryptoVaultRSAOaep.encrypt(longest, publicKey: pair.publicKey)
        XCTAssertEqual(encrypted.count, 384)
        XCTAssertEqual(try oaep.decrypt(encrypted, privateKey: pair.privateKey), longest)
        XCTAssertEqual(try oaep.publicKey(privateKey: pair.privateKey), pair.publicKey)
        assert(.encryptionFailed) { _ = try CryptoVaultRSAOaep.encrypt(longest + [0], publicKey: pair.publicKey) }
        assert(.keyUnavailable) { _ = try oaep.publicKey(privateKey: Data([1])) }
    }

    func testPssRoundTripAndFailures() throws {
        let pair = try pss.generateKeyPair()
        let signature = try pss.sign(message, privateKey: pair.privateKey)
        XCTAssertNoThrow(try CryptoVaultRSAPSS.verify(signature, for: message, publicKey: pair.publicKey))
        XCTAssertEqual(try pss.publicKey(privateKey: pair.privateKey), pair.publicKey)
        assert(.verificationFailed) { try CryptoVaultRSAPSS.verify(signature, for: Data("other".utf8), publicKey: pair.publicKey) }
        assert(.signingFailed) { _ = try pss.sign(message, privateKey: Data([1])) }
    }
}
