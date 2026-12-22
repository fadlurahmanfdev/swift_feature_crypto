import CryptoKit
import XCTest

@testable import CryptoVault

/// Runs `Vectors/aes-gcm-v1.json`, the file every platform must pass.
final class AESVectorTests: XCTestCase {
    private struct Primitive: Decodable {
        let name, key, nonce, aad, plaintext, ciphertext, tag: String
    }

    private struct SealedVector: Decodable {
        let name, key, aad, plaintext, nonce, sealed: String
    }

    private struct NegativeVector: Decodable {
        let name, key, aad, sealed: String
    }

    private struct VectorFile: Decodable {
        let primitive: [Primitive]
        let sealed: [SealedVector]
        let negative: [NegativeVector]
    }

    private func loadVectors() throws -> VectorFile {
        try VectorLoader.load("aes-gcm-v1", as: VectorFile.self)
    }

    func testVectorFileHasContent() throws {
        let vectors = try loadVectors()
        XCTAssertGreaterThanOrEqual(vectors.primitive.count, 2)
        XCTAssertGreaterThanOrEqual(vectors.sealed.count, 4)
        XCTAssertGreaterThanOrEqual(vectors.negative.count, 8)
    }

    /// The primitive (CryptoKit AES-256-GCM) against known answers.
    func testPrimitiveKnownAnswers() throws {
        for vector in try loadVectors().primitive {
            let key = SymmetricKey(data: Data(hex: vector.key))
            let nonce = try AES.GCM.Nonce(data: Data(hex: vector.nonce))
            let aad = Data(hex: vector.aad)

            let box = try AES.GCM.seal(
                Data(hex: vector.plaintext), using: key, nonce: nonce, authenticating: aad
            )
            XCTAssertEqual(Data(box.ciphertext), Data(hex: vector.ciphertext), vector.name)
            XCTAssertEqual(Data(box.tag), Data(hex: vector.tag), vector.name)

            let opened = try AES.GCM.open(box, using: key, authenticating: aad)
            XCTAssertEqual(opened, Data(hex: vector.plaintext), vector.name)
        }
    }

    /// Stored sealed values decrypt, and the library reproduces them byte for byte.
    func testSealedVectors() throws {
        for vector in try loadVectors().sealed {
            let key = SymmetricKey(data: Data(hex: vector.key))
            let sealed = Data(hex: vector.sealed)
            let aad = Data(hex: vector.aad)

            let opened = try CryptoVaultAES.decrypt(sealed, using: key, authenticating: aad)
            XCTAssertEqual(opened, Data(hex: vector.plaintext), vector.name)

            let rebuilt = try CryptoVaultAES.encrypt(
                Data(hex: vector.plaintext),
                using: key,
                authenticating: aad,
                nonce: AES.GCM.Nonce(data: Data(hex: vector.nonce))
            )
            XCTAssertEqual(rebuilt, sealed, vector.name)
        }
    }

    func testNegativeVectorsAllFailWithTheSameError() throws {
        for vector in try loadVectors().negative {
            let key = SymmetricKey(data: Data(hex: vector.key))
            XCTAssertThrowsError(
                try CryptoVaultAES.decrypt(
                    Data(hex: vector.sealed), using: key, authenticating: Data(hex: vector.aad)
                ),
                vector.name
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed, vector.name)
            }
        }
    }
}
