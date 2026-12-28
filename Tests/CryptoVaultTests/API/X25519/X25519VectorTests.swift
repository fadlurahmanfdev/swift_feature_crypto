import CryptoKit
import XCTest

@testable import CryptoVault

/// Runs `Vectors/ecdh-hkdf-v1.json`, the file every platform must pass.
final class X25519VectorTests: XCTestCase {
    private struct X25519Vector: Decodable {
        let name, alicePrivate, alicePublic, bobPrivate, bobPublic, shared: String
    }

    private struct HKDFVector: Decodable {
        let name, ikm, salt, info, okm: String
    }

    private struct DerivedKey: Decodable {
        let info, key: String
    }

    private struct Party: Decodable {
        let name, privateKey, publicKey, peerPublicKey: String
    }

    private struct DerivedVector: Decodable {
        let name, salt: String
        let parties: [Party]
        let keys: [DerivedKey]
    }

    private struct RejectedKey: Decodable {
        let name, publicKey: String
    }

    private struct VectorFile: Decodable {
        let x25519: [X25519Vector]
        let hkdf: [HKDFVector]
        let derived: [DerivedVector]
        let rejectedPeerKeys: [RejectedKey]
    }

    private func loadVectors() throws -> VectorFile {
        try VectorLoader.load("ecdh-hkdf-v1", as: VectorFile.self)
    }

    private func bytes(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    func testVectorFileHasContent() throws {
        let vectors = try loadVectors()
        XCTAssertGreaterThanOrEqual(vectors.x25519.count, 1)
        XCTAssertGreaterThanOrEqual(vectors.hkdf.count, 1)
        XCTAssertGreaterThanOrEqual(vectors.derived.count, 1)
        XCTAssertGreaterThanOrEqual(vectors.rejectedPeerKeys.count, 8)
    }

    /// The primitive (CryptoKit X25519) against RFC 7748.
    func testX25519KnownAnswers() throws {
        for vector in try loadVectors().x25519 {
            let alice = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(hex: vector.alicePrivate))
            let bob = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(hex: vector.bobPrivate))

            XCTAssertEqual(alice.publicKey.rawRepresentation, Data(hex: vector.alicePublic), vector.name)
            XCTAssertEqual(bob.publicKey.rawRepresentation, Data(hex: vector.bobPublic), vector.name)

            let fromAlice = try alice.sharedSecretFromKeyAgreement(with: bob.publicKey)
            let fromBob = try bob.sharedSecretFromKeyAgreement(with: alice.publicKey)
            XCTAssertEqual(fromAlice.withUnsafeBytes { Data($0) }, Data(hex: vector.shared), vector.name)
            XCTAssertEqual(fromBob.withUnsafeBytes { Data($0) }, Data(hex: vector.shared), vector.name)
        }
    }

    @available(iOS 14.0, *)
    /// The primitive (CryptoKit HKDF-SHA256) against RFC 5869.
    func testHKDFKnownAnswers() throws {
        for vector in try loadVectors().hkdf {
            let expected = Data(hex: vector.okm)
            let okm = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: Data(hex: vector.ikm)),
                salt: Data(hex: vector.salt),
                info: Data(hex: vector.info),
                outputByteCount: expected.count
            )
            XCTAssertEqual(bytes(okm), expected, vector.name)
        }
    }

    @available(iOS 14.0, *)
    /// Both parties reproduce the keys that OpenSSL derived.
    func testDerivedKeysMatchOpenSSLOnBothSides() throws {
        for vector in try loadVectors().derived {
            for party in vector.parties {
                let secret = try CryptoVaultX25519().sharedSecret(
                    privateKey: Data(hex: party.privateKey), peerPublicKey: Data(hex: party.peerPublicKey)
                )
                for entry in vector.keys {
                    let key = CryptoVaultX25519.deriveKey(
                        sharedSecret: secret, salt: Data(hex: vector.salt), info: Data(hex: entry.info)
                    )
                    XCTAssertEqual(bytes(key), Data(hex: entry.key), "\(vector.name) \(party.name)")
                }
            }
        }
    }

    func testRejectedPeerKeysAllFailWithTheSameError() throws {
        let privateKey = CryptoVaultX25519().generateKeyPair().privateKey
        for vector in try loadVectors().rejectedPeerKeys {
            XCTAssertThrowsError(
                try CryptoVaultX25519().sharedSecret(privateKey: privateKey, peerPublicKey: Data(hex: vector.publicKey)),
                vector.name
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .keyAgreementFailed, vector.name)
            }
        }
    }

    /// Two parties agree, and agree again with the roles swapped.
    func testGeneratedPairsAgreeFromBothSides() throws {
        let first = CryptoVaultX25519().generateKeyPair()
        let second = CryptoVaultX25519().generateKeyPair()
        XCTAssertEqual(
            try CryptoVaultX25519().sharedSecret(privateKey: first.privateKey, peerPublicKey: second.publicKey),
            try CryptoVaultX25519().sharedSecret(privateKey: second.privateKey, peerPublicKey: first.publicKey)
        )
    }
}
