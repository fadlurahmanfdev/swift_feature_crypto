import CryptoKit
import XCTest

@testable import CryptoVault

@available(iOS 17.0, macOS 14.0, *)
final class HPKECipherTests: XCTestCase {
    private let info = Data("test/v1/flow".utf8)
    private let aad = Data("challenge-1|user-42".utf8)
    private let plaintext = Data("correct horse battery staple".utf8)

    private let suite = HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256)

    private func flipped(_ data: Data, at index: Int) -> Data {
        var copy = data
        copy[index] ^= 0x01
        return copy
    }

    // MARK: - Round trip

    func testRoundTrip() throws {
        let pair = HPKEKeyPair()
        let sealed = try HPKECipher.seal(plaintext, to: pair.publicKey, info: info, aad: aad)
        XCTAssertEqual(try pair.open(sealed, info: info, aad: aad), plaintext)
    }

    func testRoundTripOfAnEmptyMessage() throws {
        let pair = HPKEKeyPair()
        let sealed = try HPKECipher.seal(Data(), to: pair.publicKey, info: info, aad: aad)
        XCTAssertEqual(sealed.count, HPKECipher.minimumSealedByteCount)
        XCTAssertEqual(try pair.open(sealed, info: info, aad: aad), Data())
    }

    func testSealedLengthIsEncPlusMessagePlusTag() throws {
        let sealed = try HPKECipher.seal(plaintext, to: HPKEKeyPair().publicKey, info: info)
        XCTAssertEqual(sealed.count, 32 + plaintext.count + 16)
    }

    func testEverySealUsesAFreshKeyAndGivesAnotherCiphertext() throws {
        let publicKey = HPKEKeyPair().publicKey
        let first = try HPKECipher.seal(plaintext, to: publicKey, info: info, aad: aad)
        let second = try HPKECipher.seal(plaintext, to: publicKey, info: info, aad: aad)

        XCTAssertNotEqual(first.prefix(32), second.prefix(32))
        XCTAssertNotEqual(first.dropFirst(32), second.dropFirst(32))
    }

    // MARK: - Interoperability with CryptoKit

    func testLibrarySealsAndCryptoKitOpens() throws {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let sealed = try HPKECipher.seal(
            plaintext, to: privateKey.publicKey.rawRepresentation, info: info, aad: aad
        )

        var recipient = try HPKE.Recipient(
            privateKey: privateKey, ciphersuite: suite, info: info, encapsulatedKey: sealed.prefix(32)
        )
        XCTAssertEqual(try recipient.open(sealed.dropFirst(32), authenticating: aad), plaintext)
    }

    func testCryptoKitSealsAndLibraryOpens() throws {
        let pair = HPKEKeyPair()
        var sender = try HPKE.Sender(
            recipientKey: try Curve25519.KeyAgreement.PublicKey(rawRepresentation: pair.publicKey),
            ciphersuite: suite,
            info: info
        )
        let ciphertext = try sender.seal(plaintext, authenticating: aad)

        XCTAssertEqual(
            try pair.open(sender.encapsulatedKey + ciphertext, info: info, aad: aad),
            plaintext
        )
    }

    // MARK: - Failure cases

    func testWrongKeyFails() throws {
        let sealed = try HPKECipher.seal(plaintext, to: HPKEKeyPair().publicKey, info: info, aad: aad)
        XCTAssertThrowsError(try HPKEKeyPair().open(sealed, info: info, aad: aad)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed)
        }
    }

    func testWrongInfoFails() throws {
        let pair = HPKEKeyPair()
        let sealed = try HPKECipher.seal(plaintext, to: pair.publicKey, info: info, aad: aad)
        XCTAssertThrowsError(try pair.open(sealed, info: Data("test/v1/other".utf8), aad: aad)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed)
        }
    }

    func testWrongAadFails() throws {
        let pair = HPKEKeyPair()
        let sealed = try HPKECipher.seal(plaintext, to: pair.publicKey, info: info, aad: aad)
        XCTAssertThrowsError(try pair.open(sealed, info: info, aad: Data("challenge-2|user-42".utf8))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed)
        }
    }

    func testEmptyInfoAndAadArePassedThroughAndMustMatch() throws {
        let pair = HPKEKeyPair()
        let sealed = try HPKECipher.seal(plaintext, to: pair.publicKey, info: Data())
        XCTAssertEqual(try pair.open(sealed, info: Data()), plaintext)

        let other = HPKEKeyPair()
        let withAad = try HPKECipher.seal(plaintext, to: other.publicKey, info: Data())
        XCTAssertThrowsError(try other.open(withAad, info: Data(), aad: aad))
    }

    func testAChangedByteAnywhereFails() throws {
        let publicKeyOwner = Curve25519.KeyAgreement.PrivateKey()
        let sealed = try HPKECipher.seal(
            plaintext, to: publicKeyOwner.publicKey.rawRepresentation, info: info, aad: aad
        )

        // First byte of enc, first byte of the ciphertext, last byte of the tag.
        for index in [0, 32, sealed.count - 1] {
            XCTAssertThrowsError(
                try HPKEKeyPair(privateKey: publicKeyOwner).open(flipped(sealed, at: index), info: info, aad: aad),
                "byte \(index)"
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed)
            }
        }
    }

    func testShortInputFails() throws {
        for count in [0, 1, 47] {
            XCTAssertThrowsError(
                try HPKEKeyPair().open(Data(repeating: 0x42, count: count), info: info, aad: aad),
                "\(count) bytes"
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed)
            }
        }
    }

    func testPublicKeyOfTheWrongLengthFails() {
        for count in [0, 31, 33] {
            XCTAssertThrowsError(
                try HPKECipher.seal(plaintext, to: Data(repeating: 0x42, count: count), info: info),
                "\(count) bytes"
            ) { error in
                XCTAssertEqual(error as? CryptoVaultError, .encryptionFailed)
            }
        }
    }

    /// CryptoKit rejects the all-zero and small-order points, so the library
    /// adds no check of its own. `HPKEVectorTests` runs the full list. This
    /// test fails if a platform ever stops rejecting them.
    func testSmallOrderPointsAreRejectedOnBothHalves() {
        let zero = Data(repeating: 0, count: 32)
        XCTAssertThrowsError(try HPKECipher.seal(plaintext, to: zero, info: info))
        XCTAssertThrowsError(try HPKEKeyPair().open(zero + Data(repeating: 0x42, count: 30), info: info))
    }

    func testEveryOpenFailureLooksTheSame() throws {
        let pair = HPKEKeyPair()
        let sealed = try HPKECipher.seal(plaintext, to: pair.publicKey, info: info, aad: aad)
        let cases: [() throws -> Data] = [
            { try HPKEKeyPair().open(sealed, info: self.info, aad: self.aad) },
            { try HPKEKeyPair().open(Data(), info: self.info, aad: self.aad) },
            { try HPKEKeyPair().open(self.flipped(sealed, at: 40), info: self.info, aad: self.aad) },
        ]
        for attempt in cases {
            XCTAssertThrowsError(try attempt()) { error in
                XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed)
            }
        }
    }

    // MARK: - Inputs and lifetime

    func testPublicKeyAndSealedInputFromDataSlicesWork() throws {
        let pair = HPKEKeyPair()
        let paddedKey = Data([0xAA]) + pair.publicKey + Data([0xBB])
        let sealed = try HPKECipher.seal(plaintext, to: paddedKey[1..<33], info: info, aad: aad)

        let paddedSealed = Data([0xAA]) + sealed + Data([0xBB])
        let slice = paddedSealed[1..<(1 + sealed.count)]
        XCTAssertNotEqual(slice.startIndex, 0)
        XCTAssertEqual(try pair.open(slice, info: info, aad: aad), plaintext)
    }

    func testAPairOpensOnlyOnce() throws {
        let pair = HPKEKeyPair()
        let sealed = try HPKECipher.seal(plaintext, to: pair.publicKey, info: info, aad: aad)

        XCTAssertNoThrow(try pair.open(sealed, info: info, aad: aad))
        XCTAssertThrowsError(try pair.open(sealed, info: info, aad: aad)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed)
        }
    }

    func testAFailedOpenAlsoUsesUpThePair() throws {
        let pair = HPKEKeyPair()
        let sealed = try HPKECipher.seal(plaintext, to: pair.publicKey, info: info, aad: aad)

        XCTAssertThrowsError(try pair.open(sealed, info: Data("wrong".utf8), aad: aad))
        XCTAssertThrowsError(try pair.open(sealed, info: info, aad: aad))
    }

    func testOnlyOneOfManyConcurrentOpensPasses() throws {
        let pair = HPKEKeyPair()
        let sealed = try HPKECipher.seal(plaintext, to: pair.publicKey, info: info, aad: aad)

        let lock = NSLock()
        var successes = 0
        DispatchQueue.concurrentPerform(iterations: 32) { _ in
            if (try? pair.open(sealed, info: info, aad: aad)) != nil {
                lock.lock()
                successes += 1
                lock.unlock()
            }
        }
        XCTAssertEqual(successes, 1)
    }

    // MARK: - Roles

    /// The library has no roles: each party can seal and each can open.
    func testTwoPartiesSwapRoles() throws {
        let a = HPKEKeyPair()
        let b = HPKEKeyPair()

        let toB = try HPKECipher.seal(Data("from a".utf8), to: b.publicKey, info: info, aad: aad)
        XCTAssertEqual(try b.open(toB, info: info, aad: aad), Data("from a".utf8))

        let toA = try HPKECipher.seal(Data("from b".utf8), to: a.publicKey, info: info, aad: aad)
        XCTAssertEqual(try a.open(toA, info: info, aad: aad), Data("from b".utf8))
    }

    func testOnePartyCanSealToItselfAndOpen() throws {
        let pair = HPKEKeyPair()
        let sealed = try HPKECipher.seal(plaintext, to: pair.publicKey, info: info, aad: aad)
        XCTAssertEqual(try pair.open(sealed, info: info, aad: aad), plaintext)
    }
}
