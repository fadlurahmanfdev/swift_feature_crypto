import XCTest

@testable import CryptoVault

final class CryptoVaultEd25519Tests: XCTestCase {
    private struct Signature: Decodable { let name, seed, publicKey, message, signature: String }
    private struct Rejected: Decodable { let name, publicKey, message, signature: String }
    private struct VectorFile: Decodable {
        let signatures: [Signature]
        let rejectedSignatures: [Rejected]
    }

    private let ed25519 = CryptoVaultEd25519()

    private func vectors() throws -> VectorFile {
        try VectorLoader.load("ed25519-v1", as: VectorFile.self)
    }

    /// CryptoKit signs with randomness, so a new signature is verified and not
    /// compared byte for byte.
    func testSigningWithVectorSeeds() throws {
        for vector in try vectors().signatures {
            let message = Data(hex: vector.message)
            let publicKey = Data(hex: vector.publicKey)
            let signature = try ed25519.sign(message, privateKey: Data(hex: vector.seed))
            XCTAssertNoThrow(try CryptoVaultEd25519.verify(signature, for: message, publicKey: publicKey), vector.name)
            XCTAssertNoThrow(try CryptoVaultEd25519.verify(Data(hex: vector.signature), for: message, publicKey: publicKey), vector.name)
        }
    }

    func testRejectedVectorsFail() throws {
        for vector in try vectors().rejectedSignatures {
            XCTAssertThrowsError(try CryptoVaultEd25519.verify(Data(hex: vector.signature), for: Data(hex: vector.message), publicKey: Data(hex: vector.publicKey)), vector.name) {
                XCTAssertEqual($0 as? CryptoVaultError, .verificationFailed, vector.name)
            }
        }
    }

    func testGeneratedPairAndWrongKeys() throws {
        let pair = ed25519.generateKeyPair()
        XCTAssertEqual(pair.privateKey.count, 32)
        let signature = try ed25519.sign(Data("m".utf8), privateKey: pair.privateKey)
        XCTAssertNoThrow(try CryptoVaultEd25519.verify(signature, for: Data("m".utf8), publicKey: pair.publicKey))
        XCTAssertThrowsError(try CryptoVaultEd25519.verify(signature, for: Data("m".utf8), publicKey: ed25519.generateKeyPair().publicKey))
        XCTAssertThrowsError(try ed25519.sign(Data(), privateKey: Data(count: 31))) {
            XCTAssertEqual($0 as? CryptoVaultError, .signingFailed)
        }
    }
}
