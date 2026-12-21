import CryptoKit
import XCTest

@testable import CryptoVault

final class CryptoVaultP256Tests: XCTestCase {
    private func configuration(
        requireHardware: Bool = false, authentication: UserAuthentication = .none
    ) -> CryptoVaultP256Configuration {
        CryptoVaultP256Configuration(
            service: "com.example.wrap", requireHardware: requireHardware, userAuthentication: authentication
        )
    }

    private func makeKey(hardware: Bool = false, requireHardware: Bool = false,
                         authentication: UserAuthentication = .none) throws -> CryptoVaultP256 {
        try CryptoVaultP256(
            configuration: configuration(requireHardware: requireHardware, authentication: authentication),
            vault: InMemoryWrappingKeyVault(hardwareAvailable: hardware)
        )
    }

    func testRoundTripForSeveralSizes() throws {
        let key = try makeKey()
        let info = try key.generateKey()
        XCTAssertEqual(info.publicKey.count, 65)
        XCTAssertEqual(info.publicKey.first, 0x04)
        XCTAssertEqual(try key.keyInfo(), info)

        for size in [0, 1, 32, 4_096] {
            let secret = Data((0..<size).map { UInt8(truncatingIfNeeded: $0) })
            let wrapped = try key.encrypt(secret)
            XCTAssertEqual(wrapped.count, 65 + size + 16, "ephemeral key, ciphertext, tag")
            XCTAssertEqual(try key.decrypt(wrapped), secret)
        }
    }

    func testAnAESKeyRoundTripsAndStillWorks() throws {
        let key = try makeKey()
        _ = try key.generateKey()
        let aes = AESGCMCipher.generateKey()

        let wrapped = try key.encrypt(aes.withUnsafeBytes { Data($0) })
        let restored = SymmetricKey(data: try key.decrypt(wrapped))

        let sealed = try AESGCMCipher.encrypt(Data("hello".utf8), using: aes)
        XCTAssertEqual(try AESGCMCipher.decrypt(sealed, using: restored), Data("hello".utf8))
    }

    func testWrappingIsRandomised() throws {
        let key = try makeKey()
        _ = try key.generateKey()
        let secret = Data(repeating: 7, count: 32)
        XCTAssertNotEqual(try key.encrypt(secret), try key.encrypt(secret))
    }

    func testAnotherKeyCannotUnwrap() throws {
        let a = try makeKey(), b = try makeKey()
        _ = try a.generateKey(); _ = try b.generateKey()
        let wrapped = try a.encrypt(Data(repeating: 1, count: 32))
        XCTAssertThrowsError(try b.decrypt(wrapped)) { XCTAssertEqual($0 as? CryptoVaultError, .keyUnavailable) }
    }

    func testChangedTruncatedAndEmptyInputsAreRejected() throws {
        let key = try makeKey()
        _ = try key.generateKey()
        let wrapped = try key.encrypt(Data(repeating: 1, count: 32))

        for index in [0, 40, wrapped.count - 1] {
            var changed = wrapped
            changed[index] ^= 0x01
            XCTAssertThrowsError(try key.decrypt(changed), "byte \(index)")
        }
        XCTAssertThrowsError(try key.decrypt(wrapped.dropLast()))
        XCTAssertThrowsError(try key.decrypt(wrapped.prefix(64)))
        XCTAssertThrowsError(try key.decrypt(Data()))
    }

    func testNoOverwriteAndDelete() throws {
        let key = try makeKey()
        _ = try key.generateKey()
        XCTAssertThrowsError(try key.generateKey()) { XCTAssertEqual($0 as? CryptoVaultError, .keyAlreadyExists) }

        let wrapped = try key.encrypt(Data(repeating: 1, count: 32))
        try key.deleteKey()
        XCTAssertNil(try key.keyInfo())
        XCTAssertNoThrow(try key.deleteKey())
        XCTAssertThrowsError(try key.decrypt(wrapped)) { XCTAssertEqual($0 as? CryptoVaultError, .keyUnavailable) }
        XCTAssertThrowsError(try key.encrypt(Data([1]))) { XCTAssertEqual($0 as? CryptoVaultError, .wrappingFailed) }
    }

    func testHardwarePolicy() throws {
        let noEnclave = try makeKey(requireHardware: true)
        XCTAssertThrowsError(try noEnclave.generateKey()) { XCTAssertEqual($0 as? CryptoVaultError, .hardwareUnavailable) }

        // A software key cannot ask the user, so a level needs the enclave.
        for level in [UserAuthentication.userPresence, .biometryCurrentSet] {
            let key = try makeKey(authentication: level)
            XCTAssertThrowsError(try key.generateKey()) { XCTAssertEqual($0 as? CryptoVaultError, .hardwareUnavailable) }
        }

        let withEnclave = try makeKey(hardware: true, requireHardware: true, authentication: .userPresence)
        XCTAssertEqual(try withEnclave.generateKey().protection, .hardware)
        XCTAssertEqual(try makeKey().generateKey().protection, .software)
    }

    func testTheProtectionOfAWrappedSecret() {
        XCTAssertEqual(CryptoVaultP256Info(publicKey: Data(), protection: .hardware).wrappedSecretProtection, .hardwareWrapped)
        XCTAssertEqual(CryptoVaultP256Info(publicKey: Data(), protection: .software).wrappedSecretProtection, .software)
    }

    /// Either party can hold the key: A wraps to B's public key, B unwraps, and
    /// the roles swap.
    func testRolesSwap() throws {
        let a = try makeKey(), b = try makeKey()
        let infoA = try a.generateKey(), infoB = try b.generateKey()
        let secret = Data(repeating: 5, count: 32)

        XCTAssertEqual(try b.decrypt(try P256Encryptor.encrypt(secret, publicKey: infoB.publicKey)), secret)
        XCTAssertEqual(try a.decrypt(try P256Encryptor.encrypt(secret, publicKey: infoA.publicKey)), secret)
        XCTAssertThrowsError(try a.decrypt(try P256Encryptor.encrypt(secret, publicKey: infoB.publicKey)))
    }

    func testConfigurationIsValidated() {
        for service in ["", String(repeating: "a", count: 129)] {
            XCTAssertThrowsError(try CryptoVaultP256(
                configuration: CryptoVaultP256Configuration(service: service, requireHardware: false, userAuthentication: .none)
            )) { XCTAssertEqual($0 as? CryptoVaultError, .invalidConfiguration) }
        }
    }
}

final class P256EncryptorTests: XCTestCase {
    private let secret = Data(repeating: 3, count: 32)

    func testBadPublicKeysAreRejectedWithOneError() throws {
        let good = P256.KeyAgreement.PrivateKey().publicKey.x963Representation
        var offCurve = good
        offCurve[offCurve.count - 1] ^= 0x01
        let compressed = P256.KeyAgreement.PrivateKey().publicKey.compressedRepresentation
        let otherCurve = P384.KeyAgreement.PrivateKey().publicKey.x963Representation

        let cases: [(String, Data)] = [
            ("empty", Data()),
            ("short", good.prefix(64)),
            ("long", good + Data([0])),
            ("no prefix (raw x and y)", good.dropFirst()),
            ("compressed", compressed),
            ("off the curve", offCurve),
            ("all zero", Data(repeating: 0, count: 65)),
            ("infinity", Data([0x00])),
            ("another curve", otherCurve),
            ("wrong prefix", Data([0x05]) + good.dropFirst()),
        ]
        for (name, key) in cases {
            XCTAssertThrowsError(try P256Encryptor.encrypt(secret, publicKey: key), name) {
                XCTAssertEqual($0 as? CryptoVaultError, .wrappingFailed, name)
            }
        }
        XCTAssertNoThrow(try P256Encryptor.encrypt(secret, publicKey: good))
    }

    func testPublicKeyFromADataSliceWorks() throws {
        let good = P256.KeyAgreement.PrivateKey().publicKey.x963Representation
        XCTAssertNoThrow(try P256Encryptor.encrypt(secret, publicKey: (Data([9]) + good).dropFirst()))
    }
}
