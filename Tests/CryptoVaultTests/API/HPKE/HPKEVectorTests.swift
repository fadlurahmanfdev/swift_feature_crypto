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
        XCTAssertGreaterThanOrEqual(vectors.rejectedPublicKeys.count, 9)
    }

    /// The CFRG known answer opens to the stored plaintext.
    func testOpenKnownAnswers() throws {
        for vector in try loadVectors().open {
            let privateKey = Data(hex: vector.privateKey)
            let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
            XCTAssertEqual(key.publicKey.rawRepresentation, Data(hex: vector.publicKey), vector.name)

            let opened = try CryptoVaultHPKE().open(
                Data(hex: vector.sealed), privateKey: privateKey,
                info: Data(hex: vector.info), aad: Data(hex: vector.aad)
            )
            XCTAssertEqual(opened, Data(hex: vector.plaintext), vector.name)
        }
    }

    /// Wrong lengths, the all-zero point and small-order points all end in the same error.
    func testSealRejectsBadPublicKeys() throws {
        for vector in try loadVectors().rejectedPublicKeys {
            XCTAssertThrowsError(
                try CryptoVaultHPKE.seal(Data("m".utf8), to: Data(hex: vector.publicKey), info: Data(), aad: Data()),
                vector.name
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .encryptionFailed, vector.name)
            }
        }
    }

    /// A 32-byte bad point at the front of a sealed value fails to open.
    func testOpenRejectsBadEncapsulatedKeys() throws {
        let privateKey = CryptoVaultHPKE().generateKeyPair().privateKey
        for vector in try loadVectors().rejectedPublicKeys where vector.publicKey.count == 64 {
            let sealed = Data(hex: vector.publicKey) + Data(repeating: 0x42, count: 20 + 16)
            XCTAssertThrowsError(
                try CryptoVaultHPKE().open(sealed, privateKey: privateKey, info: Data(), aad: Data()),
                vector.name
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed, vector.name)
            }
        }
    }
}
