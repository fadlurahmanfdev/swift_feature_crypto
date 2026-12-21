import CryptoKit
import XCTest

@testable import CryptoVault

final class X25519KeyAgreementTests: XCTestCase {
    private let salt = Data("test/v1/salt".utf8)
    private let info = Data("test purpose".utf8)
    private let plaintext = Data("correct horse battery staple".utf8)

    private func bytes(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    /// A party written with CryptoKit only, as another implementation would be.
    private func cryptoKitKey(
        _ privateKey: Curve25519.KeyAgreement.PrivateKey,
        peerPublicKey: Data,
        salt: Data,
        info: Data
    ) throws -> SymmetricKey {
        let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublicKey)
        return try privateKey.sharedSecretFromKeyAgreement(with: peer).hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: salt, sharedInfo: info, outputByteCount: 32
        )
    }

    // MARK: - Agreement

    func testTwoPairsDeriveTheSameKey() throws {
        let a = X25519KeyPair()
        let b = X25519KeyPair()

        let keyA = try a.agree(with: b.publicKey).deriveKey(salt: salt, info: info)
        let keyB = try b.agree(with: a.publicKey).deriveKey(salt: salt, info: info)

        XCTAssertEqual(bytes(keyA), bytes(keyB))
        XCTAssertEqual(bytes(keyA).count, X25519KeyAgreement.derivedKeyByteCount)
    }

    func testInteroperatesWithCryptoKitInBothDirections() throws {
        let other = Curve25519.KeyAgreement.PrivateKey()
        let pair = X25519KeyPair()

        let ours = try pair.agree(with: other.publicKey.rawRepresentation).deriveKey(salt: salt, info: info)
        let theirs = try cryptoKitKey(other, peerPublicKey: pair.publicKey, salt: salt, info: info)
        XCTAssertEqual(bytes(ours), bytes(theirs))
    }

    func testEveryPairHasItsOwnPublicKey() {
        let first = X25519KeyPair()
        let second = X25519KeyPair()
        XCTAssertEqual(first.publicKey.count, X25519KeyPair.publicKeyByteCount)
        XCTAssertNotEqual(first.publicKey, second.publicKey)
    }

    func testPeerKeyFromDataSliceWorks() throws {
        let peer = X25519KeyPair().publicKey
        let padded = Data([0xAA]) + peer + Data([0xBB])
        let slice = padded[1..<33]
        XCTAssertNotEqual(slice.startIndex, 0)
        XCTAssertNoThrow(try X25519KeyPair().agree(with: slice))
    }

    // MARK: - One agreement per pair

    func testAPairAgreesOnlyOnce() throws {
        let pair = X25519KeyPair()
        let peer = X25519KeyPair().publicKey

        XCTAssertNoThrow(try pair.agree(with: peer))
        XCTAssertThrowsError(try pair.agree(with: peer)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyAgreementFailed)
        }
    }

    func testAFailedAgreementAlsoUsesUpThePair() throws {
        let pair = X25519KeyPair()
        XCTAssertThrowsError(try pair.agree(with: Data(repeating: 0, count: 32)))
        XCTAssertThrowsError(try pair.agree(with: X25519KeyPair().publicKey)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyAgreementFailed)
        }
    }

    func testOnlyOneOfManyConcurrentAgreementsSucceeds() {
        let pair = X25519KeyPair()
        let peer = X25519KeyPair().publicKey
        let lock = NSLock()
        var successes = 0

        DispatchQueue.concurrentPerform(iterations: 32) { _ in
            if (try? pair.agree(with: peer)) != nil {
                lock.lock(); successes += 1; lock.unlock()
            }
        }
        XCTAssertEqual(successes, 1)
    }

    // MARK: - Derivation

    func testSameInputsGiveTheSameKey() throws {
        let agreement = try X25519KeyPair().agree(with: X25519KeyPair().publicKey)
        XCTAssertEqual(
            bytes(agreement.deriveKey(salt: salt, info: info)),
            bytes(agreement.deriveKey(salt: salt, info: info))
        )
    }

    func testDifferentInfoOrSaltGivesADifferentKey() throws {
        let agreement = try X25519KeyPair().agree(with: X25519KeyPair().publicKey)
        let base = bytes(agreement.deriveKey(salt: salt, info: info))
        XCTAssertNotEqual(base, bytes(agreement.deriveKey(salt: salt, info: Data("other".utf8))))
        XCTAssertNotEqual(base, bytes(agreement.deriveKey(salt: Data("other".utf8), info: info)))
        XCTAssertNotEqual(base, bytes(agreement.deriveKey(salt: Data(), info: info)))
    }

    /// The library adds nothing to `info`: the other party's bytes must match exactly.
    func testOtherPartyWithDifferentInfoCannotOpen() throws {
        let other = Curve25519.KeyAgreement.PrivateKey()
        let pair = X25519KeyPair()
        let sealed = try AESGCMCipher.encrypt(
            plaintext,
            using: pair.agree(with: other.publicKey.rawRepresentation).deriveKey(salt: salt, info: info)
        )

        let right = try cryptoKitKey(other, peerPublicKey: pair.publicKey, salt: salt, info: info)
        XCTAssertEqual(try AESGCMCipher.decrypt(sealed, using: right), plaintext)

        let wrong = try cryptoKitKey(other, peerPublicKey: pair.publicKey, salt: salt, info: Data("other".utf8))
        XCTAssertThrowsError(try AESGCMCipher.decrypt(sealed, using: wrong)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed)
        }
    }

    func testDerivedKeyWorksWithAESGCMCipher() throws {
        let key = try X25519KeyPair().agree(with: X25519KeyPair().publicKey).deriveKey(salt: salt, info: info)
        let sealed = try AESGCMCipher.encrypt(plaintext, using: key)
        XCTAssertEqual(try AESGCMCipher.decrypt(sealed, using: key), plaintext)
    }

    // MARK: - Bad peer keys

    func testBadPeerKeysThrowTheSameError() {
        let inputs: [Data] = [
            Data(),
            Data(repeating: 1, count: 31),
            Data(repeating: 1, count: 33),
            Data(repeating: 0, count: 32),
        ]
        for input in inputs {
            XCTAssertThrowsError(try X25519KeyPair().agree(with: input)) { error in
                XCTAssertEqual(error as? CryptoVaultError, .keyAgreementFailed)
            }
        }
    }
}
