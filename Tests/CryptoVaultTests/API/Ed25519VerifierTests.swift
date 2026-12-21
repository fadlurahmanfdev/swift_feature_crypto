import CryptoKit
import XCTest

@testable import CryptoVault

final class Ed25519VerifierTests: XCTestCase {
    private struct SignatureVector: Decodable {
        let name, seed, publicKey, message, signature: String
    }

    private struct RejectedVector: Decodable {
        let name, publicKey, message, signature: String
    }

    private struct VectorFile: Decodable {
        let signatures: [SignatureVector]
        let rejectedSignatures: [RejectedVector]
    }

    private func vectors() throws -> VectorFile {
        try VectorLoader.load("ed25519-v1", as: VectorFile.self)
    }

    private func signed() -> (key: Curve25519.Signing.PrivateKey, message: Data, signature: Data) {
        let key = Curve25519.Signing.PrivateKey()
        let message = Data("message".utf8)
        return (key, message, try! key.signature(for: message))
    }

    func testEveryValidVectorVerifies() throws {
        for vector in try vectors().signatures {
            XCTAssertNoThrow(
                try Ed25519Verifier.verify(
                    Data(hex: vector.signature),
                    for: Data(hex: vector.message),
                    publicKey: Data(hex: vector.publicKey)
                ),
                vector.name
            )
        }
    }

    func testEveryRejectedVectorThrowsTheSameError() throws {
        for vector in try vectors().rejectedSignatures {
            XCTAssertThrowsError(
                try Ed25519Verifier.verify(
                    Data(hex: vector.signature),
                    for: Data(hex: vector.message),
                    publicKey: Data(hex: vector.publicKey)
                ),
                vector.name
            ) { XCTAssertEqual($0 as? CryptoVaultError, .verificationFailed) }
        }
    }

    func testWrongKeyChangedByteAndWrongLengthsThrow() {
        let (key, message, signature) = signed()
        let publicKey = key.publicKey.rawRepresentation
        let otherKey = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        var changed = message
        changed[0] ^= 1

        XCTAssertNoThrow(try Ed25519Verifier.verify(signature, for: message, publicKey: publicKey))
        XCTAssertThrowsError(try Ed25519Verifier.verify(signature, for: message, publicKey: otherKey))
        XCTAssertThrowsError(try Ed25519Verifier.verify(signature, for: changed, publicKey: publicKey))
        XCTAssertThrowsError(try Ed25519Verifier.verify(signature.dropLast(), for: message, publicKey: publicKey))
        XCTAssertThrowsError(try Ed25519Verifier.verify(signature + [0], for: message, publicKey: publicKey))
        XCTAssertThrowsError(try Ed25519Verifier.verify(signature, for: message, publicKey: publicKey.dropLast()))
        XCTAssertThrowsError(try Ed25519Verifier.verify(signature, for: message, publicKey: publicKey + [0]))
    }

    func testDataSlicesVerify() throws {
        let (key, message, signature) = signed()
        let padded = Data([9, 9]) + signature
        XCTAssertNoThrow(try Ed25519Verifier.verify(
            padded.dropFirst(2), for: message, publicKey: key.publicKey.rawRepresentation
        ))
    }

    /// Two parties each sign and each verify the other's signature.
    func testEitherPartyCanSignAndVerify() throws {
        let firstSigner = try Ed25519Signer(configuration: Ed25519Configuration(), vault: InMemorySeedVault())
        let secondSigner = try Ed25519Signer(configuration: Ed25519Configuration(), vault: InMemorySeedVault())
        let firstKey = try firstSigner.generateKey().publicKey
        let secondKey = try secondSigner.generateKey().publicKey

        let message = Data("hello".utf8)
        try Ed25519Verifier.verify(try firstSigner.sign(message), for: message, publicKey: firstKey)
        try Ed25519Verifier.verify(try secondSigner.sign(message), for: message, publicKey: secondKey)

        XCTAssertThrowsError(
            try Ed25519Verifier.verify(try firstSigner.sign(message), for: message, publicKey: secondKey)
        )
    }
}
