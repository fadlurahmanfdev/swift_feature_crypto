import CryptoKit
import XCTest
@testable import CryptoVault

/// The static half of `CryptoVaultECDSAV2`. Signing needs a Secure Enclave key
/// in the Keychain, so the Example app covers it.
final class ECDSAV2VerifyTests: XCTestCase {
    private let message = Data("message".utf8)
    private let key = P256.Signing.PrivateKey()

    func testVerifiesACryptoKitSignature() throws {
        let signature = try key.signature(for: message).derRepresentation

        XCTAssertNoThrow(try CryptoVaultECDSAV2.verify(
            signature, for: message, publicKey: key.publicKey.x963Representation
        ))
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
            XCTAssertThrowsError(try CryptoVaultECDSAV2.verify(signature, for: message, publicKey: publicKey)) {
                XCTAssertEqual($0 as? CryptoVaultError, .verificationFailed)
            }
        }
    }
}
