import CryptoKit
import XCTest

@testable import CryptoVault

final class AESGCMCipherTests: XCTestCase {
    private let aad = Data("record-1".utf8)
    private let plaintext = Data("correct horse battery staple".utf8)

    private func seal(key: SymmetricKey, aad: Data? = nil) throws -> Data {
        try AESGCMCipher.encrypt(plaintext, using: key, authenticating: aad ?? self.aad)
    }

    private func assertDecryptionFails(
        _ sealed: Data,
        key: SymmetricKey,
        aad: Data? = nil,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(
            try AESGCMCipher.decrypt(sealed, using: key, authenticating: aad ?? self.aad),
            file: file,
            line: line
        ) { error in
            XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed, file: file, line: line)
        }
    }

    // MARK: - Round trip

    func testRoundTrip() throws {
        let key = AESGCMCipher.generateKey()
        let sealed = try seal(key: key)
        XCTAssertEqual(try AESGCMCipher.decrypt(sealed, using: key, authenticating: aad), plaintext)
    }

    func testRoundTripEmptyPlaintextAndAAD() throws {
        let key = AESGCMCipher.generateKey()
        let sealed = try AESGCMCipher.encrypt(Data(), using: key)
        XCTAssertEqual(sealed.count, AESGCMCipher.minimumSealedByteCount)
        XCTAssertEqual(try AESGCMCipher.decrypt(sealed, using: key), Data())
    }

    func testRoundTripFromDataSlice() throws {
        let key = AESGCMCipher.generateKey()
        let sealed = try seal(key: key)
        let padded = Data([0xAA, 0xBB]) + sealed + Data([0xCC])
        let slice = padded[2..<(2 + sealed.count)]
        XCTAssertNotEqual(slice.startIndex, 0)
        XCTAssertEqual(try AESGCMCipher.decrypt(slice, using: key, authenticating: aad), plaintext)
    }

    /// The sealed form is exactly CryptoKit's `combined`: no header, no label.
    func testSealedFormIsNonceCiphertextTag() throws {
        let key = AESGCMCipher.generateKey()
        let sealed = try seal(key: key)
        XCTAssertEqual(sealed.count, 12 + plaintext.count + 16)

        let box = try AES.GCM.SealedBox(combined: sealed)
        XCTAssertEqual(try AES.GCM.open(box, using: key, authenticating: aad), plaintext)
    }

    /// The library authenticates the caller's aad unchanged and adds nothing.
    func testAADIsUsedUnchanged() throws {
        let key = AESGCMCipher.generateKey()
        let sealed = try seal(key: key)
        let box = try AES.GCM.SealedBox(combined: sealed)
        XCTAssertEqual(try AES.GCM.open(box, using: key, authenticating: aad), plaintext)
        XCTAssertThrowsError(try AES.GCM.open(box, using: key, authenticating: Data()))
    }

    func testGenerateKeyIs256BitAndRandom() {
        let a = AESGCMCipher.generateKey()
        let b = AESGCMCipher.generateKey()
        XCTAssertEqual(a.bitCount, 256)
        XCTAssertNotEqual(a.withUnsafeBytes { Data($0) }, b.withUnsafeBytes { Data($0) })
    }

    func testFreshNonceEveryEncryption() throws {
        let key = AESGCMCipher.generateKey()
        let first = try seal(key: key)
        let second = try seal(key: key)
        XCTAssertNotEqual(first, second)
        XCTAssertNotEqual(first.prefix(12), second.prefix(12))
    }

    // MARK: - Encrypt key check

    func testEncryptRejectsKeysThatAreNot256Bit() {
        for size in [SymmetricKeySize.bits128, .bits192] {
            XCTAssertThrowsError(
                try AESGCMCipher.encrypt(plaintext, using: SymmetricKey(size: size), authenticating: aad)
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .invalidKey)
            }
        }
    }

    // MARK: - Decrypt failures (all must be the same error)

    func testWrongKeyFails() throws {
        let sealed = try seal(key: AESGCMCipher.generateKey())
        assertDecryptionFails(sealed, key: AESGCMCipher.generateKey())
    }

    func testWrongKeySizeFails() throws {
        let key = AESGCMCipher.generateKey()
        let sealed = try seal(key: key)
        assertDecryptionFails(sealed, key: SymmetricKey(size: .bits128))
    }

    func testWrongAADFails() throws {
        let key = AESGCMCipher.generateKey()
        let sealed = try seal(key: key)
        assertDecryptionFails(sealed, key: key, aad: Data("record-2".utf8))
        assertDecryptionFails(sealed, key: key, aad: Data())
    }

    func testEveryChangedByteFails() throws {
        let key = AESGCMCipher.generateKey()
        let sealed = try seal(key: key)
        for index in sealed.indices {
            var changed = sealed
            changed[index] ^= 0x01
            assertDecryptionFails(changed, key: key)
        }
    }

    func testShortInputsFail() throws {
        let key = AESGCMCipher.generateKey()
        let sealed = try AESGCMCipher.encrypt(Data(), using: key, authenticating: aad)
        XCTAssertEqual(sealed.count, AESGCMCipher.minimumSealedByteCount)
        for length in 0..<AESGCMCipher.minimumSealedByteCount {
            assertDecryptionFails(Data(sealed.prefix(length)), key: key)
        }
    }

    func testTruncatedTagFails() throws {
        let key = AESGCMCipher.generateKey()
        let sealed = try seal(key: key)
        assertDecryptionFails(Data(sealed.dropLast()), key: key)
        assertDecryptionFails(Data(sealed.dropLast(16)), key: key)
    }

    func testAppendedByteFails() throws {
        let key = AESGCMCipher.generateKey()
        let sealed = try seal(key: key)
        assertDecryptionFails(sealed + Data([0x00]), key: key)
    }

    func testAllFailureKindsGiveTheSameError() throws {
        let key = AESGCMCipher.generateKey()
        let sealed = try seal(key: key)
        let attempts: [() throws -> Data] = [
            { try AESGCMCipher.decrypt(Data(), using: key, authenticating: self.aad) },
            { try AESGCMCipher.decrypt(sealed, using: AESGCMCipher.generateKey(), authenticating: self.aad) },
            { try AESGCMCipher.decrypt(sealed, using: key, authenticating: Data()) },
            { try AESGCMCipher.decrypt(Data(sealed.dropLast()), using: key, authenticating: self.aad) },
        ]
        var errors: [CryptoVaultError] = []
        for attempt in attempts {
            do {
                _ = try attempt()
                XCTFail("expected a failure")
            } catch let error as CryptoVaultError {
                errors.append(error)
            }
        }
        XCTAssertEqual(errors.count, attempts.count)
        XCTAssertEqual(Set(errors.map { "\($0)" }), ["decryptionFailed"])
    }
}
