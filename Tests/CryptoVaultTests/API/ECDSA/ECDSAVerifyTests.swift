import CryptoKit
import XCTest
@testable import CryptoVault

/// Verification and in-memory keys. Signing with a Secure Enclave key needs a
/// device, so the Example app covers it.
final class ECDSAVerifyTests: XCTestCase {
    private let message = Data("message".utf8)
    private let key = P256.Signing.PrivateKey()

    func testVerifiesACryptoKitSignature() throws {
        let signature = try key.signature(for: message).derRepresentation

        XCTAssertNoThrow(try CryptoVaultECDSA.verify(
            signature, for: message, publicKey: key.publicKey.x963Representation
        ))
    }

    func testSignsWithAGeneratedKeyPair() throws {
        let ecdsa = CryptoVaultECDSA()
        let pair = ecdsa.generateKeyPair()
        let signature = try ecdsa.sign(message, privateKey: pair.privateKey)

        XCTAssertEqual(pair.privateKey.count, 32)
        XCTAssertNoThrow(try CryptoVaultECDSA.verify(signature, for: message, publicKey: pair.publicKey))
        XCTAssertThrowsError(try CryptoVaultECDSA.verify(
            signature, for: message, publicKey: ecdsa.generateKeyPair().publicKey
        ))
    }

    func testRejectsAMalformedPrivateKey() {
        for privateKey in [Data(), Data(count: 32), Data(repeating: 1, count: 31)] {
            XCTAssertThrowsError(try CryptoVaultECDSA().sign(message, privateKey: privateKey)) {
                XCTAssertEqual($0 as? CryptoVaultError, .signingFailed)
            }
        }
    }

    func testRejectsWrongInputs() throws {
        let signature = try key.signature(for: message).derRepresentation
        let publicKey = key.publicKey.x963Representation
        var changed = signature
        changed[changed.count - 1] ^= 0x01
        let cases: [(Data, Data, Data)] = [
            (changed, message, publicKey),
            (signature.dropLast(), message, publicKey),
            (signature, Data("other".utf8), publicKey),
            (signature, message, P256.Signing.PrivateKey().publicKey.x963Representation),
            (signature, message, publicKey.dropLast()),
        ]

        for (signature, message, publicKey) in cases {
            XCTAssertThrowsError(try CryptoVaultECDSA.verify(signature, for: message, publicKey: publicKey)) {
                XCTAssertEqual($0 as? CryptoVaultError, .verificationFailed)
            }
        }
    }
}
