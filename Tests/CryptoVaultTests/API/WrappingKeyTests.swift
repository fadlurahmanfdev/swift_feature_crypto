import CryptoKit
import XCTest

@testable import CryptoVault

final class WrappingKeyTests: XCTestCase {
    private func configuration(
        requireHardware: Bool = false, authentication: UserAuthentication = .none
    ) -> WrappingKeyConfiguration {
        WrappingKeyConfiguration(
            service: "com.example.wrap", requireHardware: requireHardware, userAuthentication: authentication
        )
    }

    private func makeKey(hardware: Bool = false, requireHardware: Bool = false,
                         authentication: UserAuthentication = .none) throws -> WrappingKey {
        try WrappingKey(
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
            let wrapped = try key.wrap(secret)
            XCTAssertEqual(wrapped.count, 65 + size + 16, "ephemeral key, ciphertext, tag")
            XCTAssertEqual(try key.unwrap(wrapped), secret)
        }
    }

    func testAnAESKeyRoundTripsAndStillWorks() throws {
        let key = try makeKey()
        _ = try key.generateKey()
        let aes = AESGCMCipher.generateKey()

        let wrapped = try key.wrap(aes)
        let restored = try key.unwrapSymmetricKey(wrapped)

        let sealed = try AESGCMCipher.encrypt(Data("hello".utf8), using: aes)
        XCTAssertEqual(try AESGCMCipher.decrypt(sealed, using: restored), Data("hello".utf8))
    }

    func testWrappingIsRandomised() throws {
        let key = try makeKey()
        _ = try key.generateKey()
        let secret = Data(repeating: 7, count: 32)
        XCTAssertNotEqual(try key.wrap(secret), try key.wrap(secret))
    }

    func testAnotherKeyCannotUnwrap() throws {
        let a = try makeKey(), b = try makeKey()
        _ = try a.generateKey(); _ = try b.generateKey()
        let wrapped = try a.wrap(Data(repeating: 1, count: 32))
        XCTAssertThrowsError(try b.unwrap(wrapped)) { XCTAssertEqual($0 as? CryptoVaultError, .keyUnavailable) }
    }

    func testChangedTruncatedAndEmptyInputsAreRejected() throws {
        let key = try makeKey()
        _ = try key.generateKey()
        let wrapped = try key.wrap(Data(repeating: 1, count: 32))

        for index in [0, 40, wrapped.count - 1] {
            var changed = wrapped
            changed[index] ^= 0x01
            XCTAssertThrowsError(try key.unwrap(changed), "byte \(index)")
        }
        XCTAssertThrowsError(try key.unwrap(wrapped.dropLast()))
        XCTAssertThrowsError(try key.unwrap(wrapped.prefix(64)))
        XCTAssertThrowsError(try key.unwrap(Data()))
    }

    func testNoOverwriteAndDelete() throws {
        let key = try makeKey()
        _ = try key.generateKey()
        XCTAssertThrowsError(try key.generateKey()) { XCTAssertEqual($0 as? CryptoVaultError, .keyAlreadyExists) }

        let wrapped = try key.wrap(Data(repeating: 1, count: 32))
        try key.deleteKey()
        XCTAssertNil(try key.keyInfo())
        XCTAssertNoThrow(try key.deleteKey())
        XCTAssertThrowsError(try key.unwrap(wrapped)) { XCTAssertEqual($0 as? CryptoVaultError, .keyUnavailable) }
        XCTAssertThrowsError(try key.wrap(Data([1]))) { XCTAssertEqual($0 as? CryptoVaultError, .wrappingFailed) }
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
        XCTAssertEqual(WrappingKeyInfo(publicKey: Data(), protection: .hardware).wrappedSecretProtection, .hardwareWrapped)
        XCTAssertEqual(WrappingKeyInfo(publicKey: Data(), protection: .software).wrappedSecretProtection, .software)
    }

    /// Either party can hold the key: A wraps to B's public key, B unwraps, and
    /// the roles swap.
    func testRolesSwap() throws {
        let a = try makeKey(), b = try makeKey()
        let infoA = try a.generateKey(), infoB = try b.generateKey()
        let secret = Data(repeating: 5, count: 32)

        XCTAssertEqual(try b.unwrap(try KeyWrapper.wrap(secret, publicKey: infoB.publicKey)), secret)
        XCTAssertEqual(try a.unwrap(try KeyWrapper.wrap(secret, publicKey: infoA.publicKey)), secret)
        XCTAssertThrowsError(try a.unwrap(try KeyWrapper.wrap(secret, publicKey: infoB.publicKey)))
    }

    func testConfigurationIsValidated() {
        for service in ["", String(repeating: "a", count: 129)] {
            XCTAssertThrowsError(try WrappingKey(
                configuration: WrappingKeyConfiguration(service: service, requireHardware: false, userAuthentication: .none)
            )) { XCTAssertEqual($0 as? CryptoVaultError, .invalidConfiguration) }
        }
    }
}

final class KeyWrapperTests: XCTestCase {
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
            XCTAssertThrowsError(try KeyWrapper.wrap(secret, publicKey: key), name) {
                XCTAssertEqual($0 as? CryptoVaultError, .wrappingFailed, name)
            }
        }
        XCTAssertNoThrow(try KeyWrapper.wrap(secret, publicKey: good))
    }

    func testPublicKeyFromADataSliceWorks() throws {
        let good = P256.KeyAgreement.PrivateKey().publicKey.x963Representation
        XCTAssertNoThrow(try KeyWrapper.wrap(secret, publicKey: (Data([9]) + good).dropFirst()))
    }
}
