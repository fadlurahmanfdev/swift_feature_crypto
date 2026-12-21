import CryptoKit
import XCTest

@testable import CryptoVault

/// Known answers from OpenSSL (`Vectors/rsa-v1.json`). They pin the two
/// parameters that Apple does not document: the MGF1 hash of the OAEP constant
/// and the salt length of the PSS constant.
final class RSAVectorTests: XCTestCase {
    private struct Key: Decodable {
        let name: String
        let bitCount: Int
        let privatePKCS1, publicPKCS1, publicSPKI: String
    }

    private struct Oaep: Decodable {
        let name, key, wrapped: String
        let secret: String?
    }

    private struct Pss: Decodable {
        let name, key, message, signature: String
    }

    private struct BadKey: Decodable {
        let name: String
        let bitCount: Int
        let publicPKCS1, publicSPKI, reason: String
    }

    private struct VectorFile: Decodable {
        let keys: [Key]
        let oaep: [Oaep]
        let rejectedOaep: [Oaep]
        let pss: [Pss]
        let rejectedPss: [Pss]
        let rejectedPublicKeys: [BadKey]
    }

    private lazy var vectors = try! VectorLoader.load("rsa-v1", as: VectorFile.self)

    private func key(_ name: String) -> Key {
        vectors.keys.first { $0.name == name }!
    }

    private func unwrappingKey(_ name: String) throws -> RSAUnwrappingKey {
        let key = key(name)
        let vault = try RSATestSupport.vault(
            privatePKCS1: Data(hex: key.privatePKCS1), publicPKCS1: Data(hex: key.publicPKCS1)
        )
        return try RSATestSupport.unwrappingKey(vault: vault)
    }

    // MARK: - Keys

    func testEveryKeyIsReadInBothEncodings() throws {
        for key in vectors.keys {
            let pkcs1 = try XCTUnwrap(RSAKeyCodec.publicKey(from: Data(hex: key.publicPKCS1), encoding: .pkcs1), key.name)
            let spki = try XCTUnwrap(RSAKeyCodec.publicKey(from: Data(hex: key.publicSPKI), encoding: .subjectPublicKeyInfo), key.name)
            XCTAssertEqual(pkcs1.modulusBitCount, key.bitCount, key.name)
            XCTAssertEqual(pkcs1, spki, key.name)
            XCTAssertEqual(
                RSAKeyCodec.encode(pkcs1, as: .subjectPublicKeyInfo), Data(hex: key.publicSPKI),
                "the SPKI the library writes is the SPKI OpenSSL writes (\(key.name))"
            )
        }
    }

    // MARK: - OAEP

    func testUnwrapsWhatOpenSSLWrapped() throws {
        for vector in vectors.oaep {
            let unwrapped = try unwrappingKey(vector.key).unwrap(Data(hex: vector.wrapped))
            XCTAssertEqual(unwrapped.withUnsafeBytes { Data($0) }, Data(hex: try XCTUnwrap(vector.secret)), vector.name)
        }
    }

    func testRejectsEveryInvalidOaepVectorWithTheSameError() throws {
        for vector in vectors.rejectedOaep {
            XCTAssertThrowsError(try unwrappingKey(vector.key).unwrap(Data(hex: vector.wrapped)), vector.name) { error in
                XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed, vector.name)
            }
        }
    }

    // MARK: - PSS

    func testVerifiesWhatOpenSSLSigned() throws {
        for vector in vectors.pss {
            let key = key(vector.key)
            try RSAVerifier.verify(
                Data(hex: vector.signature), for: Data(hex: vector.message),
                publicKey: Data(hex: key.publicPKCS1), encoding: .pkcs1
            )
            try RSAVerifier.verify(
                Data(hex: vector.signature), for: Data(hex: vector.message),
                publicKey: Data(hex: key.publicSPKI), encoding: .subjectPublicKeyInfo
            )
        }
    }

    func testRejectsEveryInvalidPssVector() throws {
        for vector in vectors.rejectedPss {
            let key = key(vector.key)
            XCTAssertThrowsError(
                try RSAVerifier.verify(
                    Data(hex: vector.signature), for: Data(hex: vector.message),
                    publicKey: Data(hex: key.publicSPKI), encoding: .subjectPublicKeyInfo
                ), vector.name
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .verificationFailed, vector.name)
            }
        }
    }

    // MARK: - Public keys

    func testRefusesEveryOutOfPolicyPublicKeyInBothEncodings() throws {
        let secret = AESGCMCipher.generateKey()
        let signature = Data(repeating: 0x42, count: 256)

        for bad in vectors.rejectedPublicKeys {
            for (encoding, hex) in [(RSAPublicKeyEncoding.pkcs1, bad.publicPKCS1), (.subjectPublicKeyInfo, bad.publicSPKI)] {
                XCTAssertThrowsError(
                    try RSAKeyWrapper.wrap(secret, publicKey: Data(hex: hex), encoding: encoding), bad.name
                ) { error in
                    XCTAssertEqual(error as? CryptoVaultError, .wrappingFailed, bad.name)
                }
                XCTAssertThrowsError(
                    try RSAVerifier.verify(signature, for: Data("x".utf8), publicKey: Data(hex: hex), encoding: encoding), bad.name
                ) { error in
                    XCTAssertEqual(error as? CryptoVaultError, .verificationFailed, bad.name)
                }
            }
        }
    }
}
