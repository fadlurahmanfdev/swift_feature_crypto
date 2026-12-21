import CryptoKit
import XCTest

@testable import CryptoVault

/// Runs `Vectors/hpke-v1.json`, the file every platform must pass.
@available(iOS 17.0, macOS 14.0, *)
final class HPKEVectorTests: XCTestCase {
    private struct OpenVector: Decodable {
        let name, privateKey, publicKey, info, aad, sealed, plaintext: String
    }

    private struct RejectedKey: Decodable {
        let name, publicKey: String
    }

    private struct VectorFile: Decodable {
        let open: [OpenVector]
        let rejectedPublicKeys: [RejectedKey]
    }

    private func loadVectors() throws -> VectorFile {
        try VectorLoader.load("hpke-v1", as: VectorFile.self)
    }

    func testVectorFileHasContent() throws {
        let vectors = try loadVectors()
        XCTAssertGreaterThanOrEqual(vectors.open.count, 1)
        XCTAssertGreaterThanOrEqual(vectors.rejectedPublicKeys.count, 8)
    }

    /// The agreed suite against the CFRG known answer.
    func testOpenKnownAnswers() throws {
        for vector in try loadVectors().open {
            let pair = HPKEKeyPair(
                privateKey: try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(hex: vector.privateKey))
            )
            XCTAssertEqual(pair.publicKey, Data(hex: vector.publicKey), vector.name)

            let plaintext = try pair.open(
                Data(hex: vector.sealed),
                info: Data(hex: vector.info),
                aad: Data(hex: vector.aad)
            )
            XCTAssertEqual(plaintext, Data(hex: vector.plaintext), vector.name)
        }
    }

    func testKnownAnswerFailsWithAnotherInfoOrAad() throws {
        for vector in try loadVectors().open {
            let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(hex: vector.privateKey))
            let sealed = Data(hex: vector.sealed)

            XCTAssertThrowsError(
                try HPKEKeyPair(privateKey: key).open(sealed, info: Data("other".utf8), aad: Data(hex: vector.aad)),
                vector.name
            )
            XCTAssertThrowsError(
                try HPKEKeyPair(privateKey: key).open(sealed, info: Data(hex: vector.info), aad: Data("other".utf8)),
                vector.name
            )
        }
    }

    func testRejectedPublicKeysAllFailWithTheSameError() throws {
        for vector in try loadVectors().rejectedPublicKeys {
            XCTAssertThrowsError(
                try HPKECipher.seal(Data("x".utf8), to: Data(hex: vector.publicKey), info: Data()),
                vector.name
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .encryptionFailed, vector.name)
            }
        }
    }

    /// The same points as the front of a sealed value.
    func testRejectedEncapsulatedKeysAllFailWithTheSameError() throws {
        let filler = Data(repeating: 0x42, count: 20 + HPKECipher.minimumSealedByteCount - HPKECipher.encapsulatedKeyByteCount)
        for vector in try loadVectors().rejectedPublicKeys {
            let enc = Data(hex: vector.publicKey)
            guard enc.count == HPKECipher.encapsulatedKeyByteCount else { continue }

            XCTAssertThrowsError(
                try HPKEKeyPair().open(enc + filler, info: Data()),
                vector.name
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed, vector.name)
            }
        }
    }
}
