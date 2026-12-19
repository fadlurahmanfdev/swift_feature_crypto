import CryptoKit
import XCTest

@testable import CryptoVault

final class AESGCMCipherTests: XCTestCase {
    private let cipher = AESGCMCipher(label: "test/v1/flow")
    private let context = Data("record-1".utf8)
    private let plaintext = Data("correct horse battery staple".utf8)

    private func makePayload(
        key: SymmetricKey,
        keyID: UInt32 = 7
    ) throws -> Data {
        try cipher.encrypt(plaintext, using: key, keyID: keyID, context: context)
    }

    private func assertDecryptionFails(
        _ payload: Data,
        key: SymmetricKey,
        keyID: UInt32 = 7,
        context: Data? = nil,
        cipher: AESGCMCipher? = nil,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(
            try (cipher ?? self.cipher).decrypt(
                payload, using: key, expectedKeyID: keyID, context: context ?? self.context
            ),
            file: file,
            line: line
        ) { error in
            XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed, file: file, line: line)
        }
    }

    // MARK: - Round trip

    func testRoundTrip() throws {
        let key = AESGCMCipher.generateKey()
        let payload = try makePayload(key: key)
        let opened = try cipher.decrypt(payload, using: key, expectedKeyID: 7, context: context)
        XCTAssertEqual(opened, plaintext)
    }

    func testRoundTripEmptyPlaintextAndContext() throws {
        let key = AESGCMCipher.generateKey()
        let payload = try cipher.encrypt(Data(), using: key, keyID: 0, context: Data())
        XCTAssertEqual(payload.count, 33)
        let opened = try cipher.decrypt(payload, using: key, expectedKeyID: 0, context: Data())
        XCTAssertEqual(opened, Data())
    }

    func testRoundTripFromDataSlice() throws {
        let key = AESGCMCipher.generateKey()
        let payload = try makePayload(key: key)
        let padded = Data([0xAA, 0xBB]) + payload + Data([0xCC])
        let slice = padded[2..<(2 + payload.count)]
        XCTAssertNotEqual(slice.startIndex, 0)
        let opened = try cipher.decrypt(slice, using: key, expectedKeyID: 7, context: context)
        XCTAssertEqual(opened, plaintext)
    }

    func testPayloadLayout() throws {
        let key = AESGCMCipher.generateKey()
        let payload = try cipher.encrypt(
            plaintext, using: key, keyID: 0x0102_0304, context: context
        )
        XCTAssertEqual(payload.count, 1 + 4 + 12 + plaintext.count + 16)
        XCTAssertEqual(Array(payload.prefix(5)), [0x01, 0x01, 0x02, 0x03, 0x04])
    }

    func testGenerateKeyIs256BitAndRandom() {
        let a = AESGCMCipher.generateKey()
        let b = AESGCMCipher.generateKey()
        XCTAssertEqual(a.bitCount, 256)
        XCTAssertNotEqual(a.withUnsafeBytes { Data($0) }, b.withUnsafeBytes { Data($0) })
    }

    func testFreshNonceEveryEncryption() throws {
        let key = AESGCMCipher.generateKey()
        let first = try makePayload(key: key)
        let second = try makePayload(key: key)
        XCTAssertNotEqual(first, second)
        XCTAssertNotEqual(first[5..<17], second[5..<17])
    }

    // MARK: - Encrypt key check

    func testEncryptRejectsKeysThatAreNot256Bit() {
        for size in [SymmetricKeySize.bits128, .bits192] {
            XCTAssertThrowsError(
                try cipher.encrypt(plaintext, using: SymmetricKey(size: size), keyID: 1, context: context)
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .invalidKey)
            }
        }
    }

    // MARK: - Decrypt failures (all must be the same error)

    func testWrongKeyFails() throws {
        let payload = try makePayload(key: AESGCMCipher.generateKey())
        assertDecryptionFails(payload, key: AESGCMCipher.generateKey())
    }

    func testWrongKeySizeFails() throws {
        let key = AESGCMCipher.generateKey()
        let payload = try makePayload(key: key)
        assertDecryptionFails(payload, key: SymmetricKey(size: .bits128))
    }

    func testWrongLabelFails() throws {
        let key = AESGCMCipher.generateKey()
        let payload = try makePayload(key: key)
        assertDecryptionFails(payload, key: key, cipher: AESGCMCipher(label: "test/v1/other"))
    }

    func testWrongContextFails() throws {
        let key = AESGCMCipher.generateKey()
        let payload = try makePayload(key: key)
        assertDecryptionFails(payload, key: key, context: Data("record-2".utf8))
        assertDecryptionFails(payload, key: key, context: Data())
    }

    func testWrongExpectedKeyIDFails() throws {
        let key = AESGCMCipher.generateKey()
        let payload = try makePayload(key: key, keyID: 7)
        assertDecryptionFails(payload, key: key, keyID: 8)
    }

    func testChangedKeyIDInPayloadFails() throws {
        let key = AESGCMCipher.generateKey()
        var payload = try makePayload(key: key, keyID: 7)
        payload[4] ^= 0x01
        assertDecryptionFails(payload, key: key, keyID: 7)
        assertDecryptionFails(payload, key: key, keyID: 6)
    }

    func testUnknownVersionFails() throws {
        let key = AESGCMCipher.generateKey()
        let payload = try makePayload(key: key)
        for version: UInt8 in [0x00, 0x02, 0xFF] {
            var changed = payload
            changed[0] = version
            assertDecryptionFails(changed, key: key)
        }
    }

    func testEveryChangedByteFails() throws {
        let key = AESGCMCipher.generateKey()
        let payload = try makePayload(key: key)
        for index in payload.indices {
            var changed = payload
            changed[index] ^= 0x01
            assertDecryptionFails(changed, key: key)
        }
    }

    func testShortPayloadsFail() throws {
        let key = AESGCMCipher.generateKey()
        let payload = try cipher.encrypt(Data(), using: key, keyID: 7, context: context)
        XCTAssertEqual(payload.count, 33)
        for length in 0..<33 {
            assertDecryptionFails(Data(payload.prefix(length)), key: key)
        }
    }

    func testTruncatedTagFails() throws {
        let key = AESGCMCipher.generateKey()
        let payload = try makePayload(key: key)
        assertDecryptionFails(Data(payload.dropLast()), key: key)
        assertDecryptionFails(Data(payload.dropLast(16)), key: key)
    }

    func testAppendedByteFails() throws {
        let key = AESGCMCipher.generateKey()
        let payload = try makePayload(key: key)
        assertDecryptionFails(payload + Data([0x00]), key: key)
    }

    func testAllFailureKindsGiveTheSameError() throws {
        let key = AESGCMCipher.generateKey()
        let payload = try makePayload(key: key)
        var errors: [CryptoVaultError] = []
        let attempts: [() throws -> Data] = [
            { try self.cipher.decrypt(Data(), using: key, expectedKeyID: 7, context: self.context) },
            { try self.cipher.decrypt(payload, using: AESGCMCipher.generateKey(), expectedKeyID: 7, context: self.context) },
            { try self.cipher.decrypt(payload, using: key, expectedKeyID: 9, context: self.context) },
            { try self.cipher.decrypt(payload, using: key, expectedKeyID: 7, context: Data()) },
            { try self.cipher.decrypt(Data(payload.dropLast()), using: key, expectedKeyID: 7, context: self.context) },
        ]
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

    // MARK: - aad construction

    func testAADLayout() {
        let aad = AESGCMCipher(label: "ab").makeAAD(keyID: 0x0A0B0C0D, context: Data([0xEE, 0xFF]))
        XCTAssertEqual(Array(aad), [0x01, 0x0A, 0x0B, 0x0C, 0x0D, 0x00, 0x02, 0x61, 0x62, 0xEE, 0xFF])
    }
}
