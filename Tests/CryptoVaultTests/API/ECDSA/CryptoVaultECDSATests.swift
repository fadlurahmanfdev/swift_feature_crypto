import XCTest

@testable import CryptoVault

final class CryptoVaultECDSATests: XCTestCase {
    func testUserAuthenticationDefaultsToNone() {
        XCTAssertEqual(CryptoVaultSecureEnclaveConfiguration().userAuthentication, .none)
    }

    func testAuthenticationFailuresAreRecognised() {
        func error(_ domain: String, _ code: Int) -> CFError {
            CFErrorCreate(nil, domain as CFString, code, nil)
        }
        XCTAssertTrue(SecKeyWrapping.isAuthenticationFailure(error("com.apple.LocalAuthentication", -2)))
        XCTAssertTrue(SecKeyWrapping.isAuthenticationFailure(error("com.apple.LocalAuthentication", -9)))
        XCTAssertTrue(SecKeyWrapping.isAuthenticationFailure(error("com.apple.LocalAuthentication", -10)))
        XCTAssertFalse(SecKeyWrapping.isAuthenticationFailure(error("com.apple.LocalAuthentication", -5)))
        XCTAssertTrue(SecKeyWrapping.isAuthenticationFailure(error(NSOSStatusErrorDomain, -128)))
        XCTAssertFalse(SecKeyWrapping.isAuthenticationFailure(error(NSOSStatusErrorDomain, -50)))
        XCTAssertFalse(SecKeyWrapping.isAuthenticationFailure(nil))
    }

    func testFailureMapping() {
        let locked = CFErrorCreate(nil, NSOSStatusErrorDomain as CFString, Int(errSecInteractionNotAllowed), nil)
        XCTAssertEqual(SecKeyWrapping.failure(locked, otherwise: .signingFailed), .keyLocked)
        XCTAssertEqual(SecKeyWrapping.failure(nil, otherwise: .signingFailed), .signingFailed)
    }

    func testDeletingAnEmptyTagIsRefused() {
        XCTAssertThrowsError(try CryptoVaultSEKeyManager().deleteSecureEnclaveKey(tag: "")) {
            XCTAssertEqual($0 as? CryptoVaultError, .invalidConfiguration)
        }
    }

    func testSoftwareKeySignAndVerify() throws {
        let ecdsa = CryptoVaultECDSA()
        let pair = ecdsa.generateKeyPair()
        let signature = try ecdsa.sign(Data("m".utf8), privateKey: pair.privateKey)
        XCTAssertNoThrow(try CryptoVaultECDSA.verify(signature, for: Data("m".utf8), publicKey: pair.publicKey))
    }
}
