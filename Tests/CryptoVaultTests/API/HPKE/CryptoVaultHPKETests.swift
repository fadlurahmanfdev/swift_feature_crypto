import XCTest

@testable import CryptoVault

@available(iOS 17.0, macOS 14.0, *)
final class CryptoVaultHPKETests: XCTestCase {
    private let info = Data("example/v1/hpke-test".utf8)
    private let aad = Data("record-1".utf8)
    private let plaintext = Data("correct horse battery staple".utf8)
    private let keys = CryptoVaultHPKE().generateKeyPair()

    private func seal(to publicKey: Data? = nil, info: Data? = nil, aad: Data? = nil) throws -> Data {
        try CryptoVaultHPKE.seal(
            plaintext, to: publicKey ?? keys.publicKey, info: info ?? self.info, aad: aad ?? self.aad
        )
    }

    private func assertOpenFails(
        _ sealed: Data,
        privateKey: Data? = nil,
        info: Data? = nil,
        aad: Data? = nil,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(
            try CryptoVaultHPKE().open(
                sealed, privateKey: privateKey ?? keys.privateKey, info: info ?? self.info, aad: aad ?? self.aad
            ),
            file: file,
            line: line
        ) { error in
            XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed, file: file, line: line)
        }
    }

    // MARK: - Round trip

    func testKeyPairSizes() {
        XCTAssertEqual(keys.privateKey.count, 32)
        XCTAssertEqual(keys.publicKey.count, 32)
    }

    func testRoundTrip() throws {
        let sealed = try seal()
        XCTAssertEqual(sealed.count, 32 + plaintext.count + 16)
        XCTAssertEqual(try CryptoVaultHPKE().open(sealed, privateKey: keys.privateKey, info: info, aad: aad), plaintext)
    }

    func testRoundTripEmptyPlaintextInfoAndAAD() throws {
        let sealed = try CryptoVaultHPKE.seal(Data(), to: keys.publicKey, info: Data(), aad: Data())
        XCTAssertEqual(sealed.count, 32 + 16)
        XCTAssertEqual(try CryptoVaultHPKE().open(sealed, privateKey: keys.privateKey, info: Data(), aad: Data()), Data())
    }

    func testOpenAcceptsADataSlice() throws {
        let padded = Data([1, 2, 3]) + (try seal()) + Data([4, 5])
        let slice = padded[3..<(padded.count - 2)]
        XCTAssertEqual(try CryptoVaultHPKE().open(slice, privateKey: keys.privateKey, info: info, aad: aad), plaintext)
    }

    /// Two parties swap roles: each seals to the other and each opens.
    func testRolesSwap() throws {
        let first = CryptoVaultHPKE().generateKeyPair()
        let second = CryptoVaultHPKE().generateKeyPair()

        let toSecond = try CryptoVaultHPKE.seal(plaintext, to: second.publicKey, info: info, aad: aad)
        XCTAssertEqual(try CryptoVaultHPKE().open(toSecond, privateKey: second.privateKey, info: info, aad: aad), plaintext)

        let toFirst = try CryptoVaultHPKE.seal(plaintext, to: first.publicKey, info: info, aad: aad)
        XCTAssertEqual(try CryptoVaultHPKE().open(toFirst, privateKey: first.privateKey, info: info, aad: aad), plaintext)
    }

    // MARK: - Fresh ephemeral key

    func testEverySealUsesANewEphemeralKey() throws {
        let first = try seal()
        let second = try seal()
        XCTAssertNotEqual(first.prefix(32), second.prefix(32), "enc")
        XCTAssertNotEqual(first, second)
    }

    // MARK: - Failure cases

    func testWrongPrivateKeyFails() throws {
        assertOpenFails(try seal(), privateKey: CryptoVaultHPKE().generateKeyPair().privateKey)
    }

    func testWrongInfoFails() throws {
        assertOpenFails(try seal(), info: Data("example/v1/other".utf8))
    }

    func testWrongAADFails() throws {
        assertOpenFails(try seal(), aad: Data("record-2".utf8))
    }

    func testEveryChangedByteFails() throws {
        let sealed = try seal()
        for index in 0..<sealed.count {
            var changed = sealed
            changed[index] ^= 0x01
            assertOpenFails(changed)
        }
    }

    func testShortInputFails() throws {
        let sealed = try seal()
        assertOpenFails(Data())
        assertOpenFails(Data(repeating: 0, count: 47))
        assertOpenFails(sealed.dropLast())
    }

    func testLongInputFails() throws {
        assertOpenFails(try seal() + Data([0]))
    }

    func testBadPrivateKeyLengthFails() throws {
        let sealed = try seal()
        assertOpenFails(sealed, privateKey: Data())
        assertOpenFails(sealed, privateKey: keys.privateKey.dropLast())
        assertOpenFails(sealed, privateKey: keys.privateKey + Data([0]))
    }

    func testBadPublicKeyLengthFailsToSeal() {
        for publicKey in [Data(), keys.publicKey.dropLast(), keys.publicKey + Data([0])] {
            XCTAssertThrowsError(try seal(to: publicKey)) { error in
                XCTAssertEqual(error as? CryptoVaultError, .encryptionFailed)
            }
        }
    }
}
