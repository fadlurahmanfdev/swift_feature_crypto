import CryptoKit
import XCTest

@testable import CryptoVault

/// Runs `Vectors/aes-gcm-v1.json`, the file every platform must pass.
final class VectorTests: XCTestCase {
    private struct Primitive: Decodable {
        let name, key, nonce, aad, plaintext, ciphertext, tag: String
    }

    private struct PayloadVector: Decodable {
        let name, key, label, context, plaintext, nonce, payload: String
        let keyID: UInt32
    }

    private struct NegativeVector: Decodable {
        let name, key, label, context, payload: String
        let expectedKeyID: UInt32
    }

    private struct VectorFile: Decodable {
        let primitive: [Primitive]
        let payloads: [PayloadVector]
        let negative: [NegativeVector]
    }

    private func loadVectors() throws -> VectorFile {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // CryptoVaultTests
            .deletingLastPathComponent()  // Tests
            .deletingLastPathComponent()  // package root
        let url = root.appendingPathComponent("Vectors/aes-gcm-v1.json")
        return try JSONDecoder().decode(VectorFile.self, from: Data(contentsOf: url))
    }

    func testVectorFileHasContent() throws {
        let vectors = try loadVectors()
        XCTAssertGreaterThanOrEqual(vectors.primitive.count, 2)
        XCTAssertGreaterThanOrEqual(vectors.payloads.count, 3)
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

    /// Stored payloads decrypt, and the format code reproduces them byte for byte.
    func testPayloadVectors() throws {
        for vector in try loadVectors().payloads {
            let cipher = AESGCMCipher(label: vector.label)
            let key = SymmetricKey(data: Data(hex: vector.key))
            let payload = Data(hex: vector.payload)

            let opened = try cipher.decrypt(
                payload, using: key, expectedKeyID: vector.keyID, context: Data(hex: vector.context)
            )
            XCTAssertEqual(opened, Data(hex: vector.plaintext), vector.name)

            let rebuilt = try cipher.encrypt(
                Data(hex: vector.plaintext),
                using: key,
                keyID: vector.keyID,
                context: Data(hex: vector.context),
                nonce: AES.GCM.Nonce(data: Data(hex: vector.nonce))
            )
            XCTAssertEqual(rebuilt, payload, vector.name)
        }
    }

    func testNegativeVectorsAllFailWithTheSameError() throws {
        for vector in try loadVectors().negative {
            let cipher = AESGCMCipher(label: vector.label)
            let key = SymmetricKey(data: Data(hex: vector.key))
            XCTAssertThrowsError(
                try cipher.decrypt(
                    Data(hex: vector.payload),
                    using: key,
                    expectedKeyID: vector.expectedKeyID,
                    context: Data(hex: vector.context)
                ),
                vector.name
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed, vector.name)
            }
        }
    }
}

extension Data {
    fileprivate init(hex: String) {
        precondition(hex.count % 2 == 0, "odd hex length")
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        self.init(bytes)
    }
}
