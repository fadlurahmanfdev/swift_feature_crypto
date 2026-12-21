import CryptoKit
import Security
import XCTest

@testable import CryptoVault

/// Runs `Vectors/key-wrapping-v1.json`. The blobs were built outside the
/// package from the documented ECIES construction, so unwrapping them confirms
/// the algorithm and the layout the library relies on.
final class KeyWrappingVectorTests: XCTestCase {
    private struct Case: Decodable {
        let name, privateKey, publicKey, secret, wrapped: String
    }

    private struct VectorFile: Decodable {
        let unwrap: [Case]
    }

    private func privateKey(_ hex: String) throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 256,
        ]
        return try XCTUnwrap(SecKeyCreateWithData(Data(hex: hex) as CFData, attributes as CFDictionary, nil))
    }

    func testOutsideBlobsUnwrap() throws {
        let file = try VectorLoader.load("key-wrapping-v1", as: VectorFile.self)
        XCTAssertFalse(file.unwrap.isEmpty)
        for vector in file.unwrap {
            let key = try privateKey(vector.privateKey)
            let wrapped = Data(hex: vector.wrapped)
            XCTAssertEqual(wrapped.count, 65 + vector.secret.count / 2 + 16, vector.name)
            XCTAssertEqual(try SecKeyWrapping.unwrap(wrapped, with: key), Data(hex: vector.secret), vector.name)

            var changed = wrapped
            changed[changed.count - 1] ^= 0x01
            XCTAssertThrowsError(try SecKeyWrapping.unwrap(changed, with: key), vector.name)
        }
    }

    /// The public API wraps to the vector's public key, and the vector's private
    /// key opens the result: the other direction of the same algorithm.
    func testLibraryBlobsOpenWithTheOutsideKey() throws {
        for vector in try VectorLoader.load("key-wrapping-v1", as: VectorFile.self).unwrap {
            let key = try privateKey(vector.privateKey)
            let secret = Data(hex: vector.secret)
            let wrapped = try P256Encryptor.encrypt(secret, publicKey: Data(hex: vector.publicKey))
            XCTAssertEqual(try SecKeyWrapping.unwrap(wrapped, with: key), secret, vector.name)
        }
    }
}
