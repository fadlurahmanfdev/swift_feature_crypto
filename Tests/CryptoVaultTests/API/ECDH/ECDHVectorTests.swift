import CryptoKit
import XCTest

@testable import CryptoVault

/// Runs `Vectors/ecdh-p256-v1.json`, the file every platform must pass.
final class ECDHVectorTests: XCTestCase {
    private struct KnownAnswer: Decodable {
        let name, firstPrivate, firstPublic, secondPrivate, secondPublic, shared: String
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

    private struct Section<T: Decodable>: Decodable {
        let vectors: [T]
    }

    private struct VectorFile: Decodable {
        let p256: Section<KnownAnswer>
        let derived: Section<DerivedVector>
        let rejectedPeerKeys: Section<RejectedKey>
    }

    private func loadVectors() throws -> VectorFile {
        try VectorLoader.load("ecdh-p256-v1", as: VectorFile.self)
    }

    private func bytes(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    func testVectorFileHasContent() throws {
        let vectors = try loadVectors()
        XCTAssertGreaterThanOrEqual(vectors.p256.vectors.count, 1)
        XCTAssertGreaterThanOrEqual(vectors.derived.vectors.count, 1)
        XCTAssertGreaterThanOrEqual(vectors.rejectedPeerKeys.vectors.count, 10)
    }

    /// The primitive (CryptoKit P-256 agreement) against RFC 5903.
    func testP256KnownAnswers() throws {
        for vector in try loadVectors().p256.vectors {
            let first = try P256.KeyAgreement.PrivateKey(rawRepresentation: Data(hex: vector.firstPrivate))
            let second = try P256.KeyAgreement.PrivateKey(rawRepresentation: Data(hex: vector.secondPrivate))

            XCTAssertEqual(first.publicKey.x963Representation, Data(hex: vector.firstPublic), vector.name)
            XCTAssertEqual(second.publicKey.x963Representation, Data(hex: vector.secondPublic), vector.name)

            let fromFirst = try first.sharedSecretFromKeyAgreement(with: second.publicKey)
            let fromSecond = try second.sharedSecretFromKeyAgreement(with: first.publicKey)
            XCTAssertEqual(fromFirst.withUnsafeBytes { Data($0) }, Data(hex: vector.shared), vector.name)
            XCTAssertEqual(fromSecond.withUnsafeBytes { Data($0) }, Data(hex: vector.shared), vector.name)
        }
    }

    @available(iOS 14.0, *)
    /// Both parties reproduce the keys that OpenSSL derived.
    func testDerivedKeysMatchOpenSSLOnBothSides() throws {
        for vector in try loadVectors().derived.vectors {
            for party in vector.parties {
                let secret = try CryptoVaultECDH().sharedSecret(
                    privateKey: Data(hex: party.privateKey), peerPublicKey: Data(hex: party.peerPublicKey)
                )
                for entry in vector.keys {
                    let key = CryptoVaultECDH.deriveKey(
                        sharedSecret: secret, salt: Data(hex: vector.salt), info: Data(hex: entry.info)
                    )
                    XCTAssertEqual(bytes(key), Data(hex: entry.key), "\(vector.name) \(party.name)")
                }
            }
        }
    }

    func testRejectedPeerKeysAllFailWithTheSameError() throws {
        let privateKey = CryptoVaultECDH().generateKeyPair().privateKey
        for vector in try loadVectors().rejectedPeerKeys.vectors {
            XCTAssertThrowsError(
                try CryptoVaultECDH().sharedSecret(privateKey: privateKey, peerPublicKey: Data(hex: vector.publicKey)),
                vector.name
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .keyAgreementFailed, vector.name)
            }
        }
    }

    /// Two parties agree, and agree again with the roles swapped.
    func testGeneratedPairsAgreeFromBothSides() throws {
        let first = CryptoVaultECDH().generateKeyPair()
        let second = CryptoVaultECDH().generateKeyPair()
        XCTAssertEqual(
            try CryptoVaultECDH().sharedSecret(privateKey: first.privateKey, peerPublicKey: second.publicKey),
            try CryptoVaultECDH().sharedSecret(privateKey: second.privateKey, peerPublicKey: first.publicKey)
        )
    }
}
