import CryptoKit
import XCTest

@testable import CryptoVault

final class CryptoVaultAESTests: XCTestCase {
    private let aad = Data("record-1".utf8)
    private let plaintext = Data("correct horse battery staple".utf8)

    private func seal(key: SymmetricKey, aad: Data? = nil) throws -> Data {
        try CryptoVaultAES.encrypt(plaintext, using: key, authenticating: aad ?? self.aad)
    }

    private func assertDecryptionFails(
        _ sealed: Data,
        key: SymmetricKey,
        aad: Data? = nil,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(
            try CryptoVaultAES.decrypt(sealed, using: key, authenticating: aad ?? self.aad),
            file: file,
            line: line
        ) { error in
            XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed, file: file, line: line)
        }
    }

    // MARK: - Round trip

    func testRoundTrip() throws {
        let key = CryptoVaultAES.generateKey()
        let sealed = try seal(key: key)
        XCTAssertEqual(try CryptoVaultAES.decrypt(sealed, using: key, authenticating: aad), plaintext)
    }

    func testRoundTripEmptyPlaintextAndAAD() throws {
        let key = CryptoVaultAES.generateKey()
        let sealed = try CryptoVaultAES.encrypt(Data(), using: key)
        XCTAssertEqual(sealed.count, CryptoVaultAES.minimumSealedByteCount)
        XCTAssertEqual(try CryptoVaultAES.decrypt(sealed, using: key), Data())
    }

    func testRoundTripFromDataSlice() throws {
        let key = CryptoVaultAES.generateKey()
        let sealed = try seal(key: key)
        let padded = Data([0xAA, 0xBB]) + sealed + Data([0xCC])
        let slice = padded[2..<(2 + sealed.count)]
        XCTAssertNotEqual(slice.startIndex, 0)
        XCTAssertEqual(try CryptoVaultAES.decrypt(slice, using: key, authenticating: aad), plaintext)
    }

    /// The sealed form is exactly CryptoKit's `combined`: no header, no label.
    func testSealedFormIsNonceCiphertextTag() throws {
        let key = CryptoVaultAES.generateKey()
        let sealed = try seal(key: key)
        XCTAssertEqual(sealed.count, 12 + plaintext.count + 16)

        let box = try AES.GCM.SealedBox(combined: sealed)
        XCTAssertEqual(try AES.GCM.open(box, using: key, authenticating: aad), plaintext)
    }

    /// The library authenticates the caller's aad unchanged and adds nothing.
    func testAADIsUsedUnchanged() throws {
        let key = CryptoVaultAES.generateKey()
        let sealed = try seal(key: key)
        let box = try AES.GCM.SealedBox(combined: sealed)
        XCTAssertEqual(try AES.GCM.open(box, using: key, authenticating: aad), plaintext)
        XCTAssertThrowsError(try AES.GCM.open(box, using: key, authenticating: Data()))
    }

    func testGenerateKeyIs256BitAndRandom() {
        let a = CryptoVaultAES.generateKey()
        let b = CryptoVaultAES.generateKey()
        XCTAssertEqual(a.bitCount, 256)
        XCTAssertNotEqual(a.withUnsafeBytes { Data($0) }, b.withUnsafeBytes { Data($0) })
    }

    func testFreshNonceEveryEncryption() throws {
        let key = CryptoVaultAES.generateKey()
        let first = try seal(key: key)
        let second = try seal(key: key)
        XCTAssertNotEqual(first, second)
        XCTAssertNotEqual(first.prefix(12), second.prefix(12))
    }

    /// A value sealed by CryptoKit with its own random nonce opens with the library.
    func testOpensAValueSealedByCryptoKit() throws {
        let key = CryptoVaultAES.generateKey()
        let box = try AES.GCM.seal(plaintext, using: key, authenticating: aad)
        let combined = try XCTUnwrap(box.combined)
        XCTAssertEqual(try CryptoVaultAES.decrypt(combined, using: key, authenticating: aad), plaintext)
    }

    func testRoundTripOfALargeMessage() throws {
        let key = CryptoVaultAES.generateKey()
        let large = Data((0..<(1 << 20)).map { UInt8(truncatingIfNeeded: $0) })
        let sealed = try CryptoVaultAES.encrypt(large, using: key, authenticating: aad)
        XCTAssertEqual(sealed.count, 12 + large.count + 16)
        XCTAssertEqual(try CryptoVaultAES.decrypt(sealed, using: key, authenticating: aad), large)
    }

    // MARK: - Encrypt key check

    func testEncryptRejectsKeysThatAreNot256Bit() {
        for size in [SymmetricKeySize.bits128, .bits192] {
            XCTAssertThrowsError(
                try CryptoVaultAES.encrypt(plaintext, using: SymmetricKey(size: size), authenticating: aad)
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .invalidKey)
            }
        }
    }

    // MARK: - Decrypt failures (all must be the same error)

    func testWrongKeyFails() throws {
        let sealed = try seal(key: CryptoVaultAES.generateKey())
        assertDecryptionFails(sealed, key: CryptoVaultAES.generateKey())
    }

    func testWrongKeySizeFails() throws {
        let key = CryptoVaultAES.generateKey()
        let sealed = try seal(key: key)
        assertDecryptionFails(sealed, key: SymmetricKey(size: .bits128))
    }

    func testWrongAADFails() throws {
        let key = CryptoVaultAES.generateKey()
        let sealed = try seal(key: key)
        assertDecryptionFails(sealed, key: key, aad: Data("record-2".utf8))
        assertDecryptionFails(sealed, key: key, aad: Data())
    }

    func testEveryChangedByteFails() throws {
        let key = CryptoVaultAES.generateKey()
        let sealed = try seal(key: key)
        for index in sealed.indices {
            var changed = sealed
            changed[index] ^= 0x01
            assertDecryptionFails(changed, key: key)
        }
    }

    func testShortInputsFail() throws {
        let key = CryptoVaultAES.generateKey()
        let sealed = try CryptoVaultAES.encrypt(Data(), using: key, authenticating: aad)
        XCTAssertEqual(sealed.count, CryptoVaultAES.minimumSealedByteCount)
        for length in 0..<CryptoVaultAES.minimumSealedByteCount {
            assertDecryptionFails(Data(sealed.prefix(length)), key: key)
        }
    }

    func testTruncatedTagFails() throws {
        let key = CryptoVaultAES.generateKey()
        let sealed = try seal(key: key)
        assertDecryptionFails(Data(sealed.dropLast()), key: key)
        assertDecryptionFails(Data(sealed.dropLast(16)), key: key)
    }

    func testAppendedByteFails() throws {
        let key = CryptoVaultAES.generateKey()
        let sealed = try seal(key: key)
        assertDecryptionFails(sealed + Data([0x00]), key: key)
    }

    func testAllFailureKindsGiveTheSameError() throws {
        let key = CryptoVaultAES.generateKey()
        let sealed = try seal(key: key)
        let attempts: [() throws -> Data] = [
            { try CryptoVaultAES.decrypt(Data(), using: key, authenticating: self.aad) },
            { try CryptoVaultAES.decrypt(sealed, using: CryptoVaultAES.generateKey(), authenticating: self.aad) },
            { try CryptoVaultAES.decrypt(sealed, using: key, authenticating: Data()) },
            { try CryptoVaultAES.decrypt(Data(sealed.dropLast()), using: key, authenticating: self.aad) },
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
