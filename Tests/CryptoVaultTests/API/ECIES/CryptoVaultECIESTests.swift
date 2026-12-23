import XCTest

@testable import CryptoVault

/// Software keys. A Secure Enclave key needs a device, so the Example app
/// covers it.
final class CryptoVaultECIESTests: XCTestCase {
    private struct VectorFile: Decodable {
        struct Unwrap: Decodable {
            let name, privateKey, secret, wrapped: String
        }

        let unwrap: [Unwrap]
    }

    private let ecies = CryptoVaultECIES()
    private let secret = Data("secret".utf8)

    func testDecryptsEveryOutsideVector() throws {
        let vectors = try VectorLoader.load("key-wrapping-v1", as: VectorFile.self).unwrap
        XCTAssertFalse(vectors.isEmpty)
        for test in vectors {
            // The file holds x963 keys (04 | x | y | d). The API takes d.
            let privateKey = Data(hex: test.privateKey).suffix(32)
            XCTAssertEqual(
                try ecies.decrypt(Data(hex: test.wrapped), privateKey: Data(privateKey)),
                Data(hex: test.secret), test.name
            )
        }
    }

    func testRoundTripAndWrongKeyOrChangedByte() throws {
        let pair = ecies.generateKeyPair()
        let encrypted = try CryptoVaultECIES.encrypt(secret, publicKey: pair.publicKey)
        XCTAssertEqual(try ecies.decrypt(encrypted, privateKey: pair.privateKey), secret)

        var changed = encrypted
        changed[changed.count - 1] ^= 0x01
        let cases = [
            (encrypted, ecies.generateKeyPair().privateKey),
            (changed, pair.privateKey),
            (Data(), pair.privateKey),
            (encrypted, Data(count: 32)),
        ]
        for (encrypted, privateKey) in cases {
            XCTAssertThrowsError(try ecies.decrypt(encrypted, privateKey: privateKey)) {
                XCTAssertEqual($0 as? CryptoVaultError, .decryptionFailed)
            }
        }
    }

    func testContainsKey() throws {
        let missing = "test.missing.\(UUID().uuidString)"
        XCTAssertFalse(try ecies.containsKey(tag: missing))
        XCTAssertFalse(try CryptoVaultECDH().containsKey(tag: missing))
        XCTAssertThrowsError(try ecies.containsKey(tag: "")) {
            XCTAssertEqual($0 as? CryptoVaultError, .invalidConfiguration)
        }
    }

    func testRejectsAMalformedPublicKey() {
        for publicKey in [Data(), Data(count: 65), Data([0x04]) + Data(count: 64)] {
            XCTAssertThrowsError(try CryptoVaultECIES.encrypt(secret, publicKey: publicKey)) {
                XCTAssertEqual($0 as? CryptoVaultError, .wrappingFailed)
            }
        }
    }
}
