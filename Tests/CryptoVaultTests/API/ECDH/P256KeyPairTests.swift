import CryptoKit
import XCTest

@testable import CryptoVault

final class P256KeyPairTests: XCTestCase {
    private let salt = Data("test/p256".utf8)
    private let info = Data("purpose".utf8)

    private func bytes(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    func testThePublicKeyIsAnUncompressedPoint() {
        let pair = P256KeyPair()
        XCTAssertEqual(pair.publicKey.count, P256KeyPair.publicKeyByteCount)
        XCTAssertEqual(pair.publicKey.first, 0x04)
        XCTAssertNotEqual(P256KeyPair().publicKey, pair.publicKey)
    }

    /// Either party can create a pair and agree: the same type serves both.
    func testTwoPartiesReachTheSameKeysAndTheRolesSwap() throws {
        for _ in 0..<2 {
            let first = P256KeyPair()
            let second = P256KeyPair()

            let fromFirst = try first.agree(with: second.publicKey).deriveKey(salt: salt, info: info)
            let fromSecond = try second.agree(with: first.publicKey).deriveKey(salt: salt, info: info)
            XCTAssertEqual(bytes(fromFirst), bytes(fromSecond))
            XCTAssertEqual(bytes(fromFirst).count, P256KeyAgreement.derivedKeyByteCount)
        }
    }

    func testAnotherPurposeOrSaltGivesAnotherKey() throws {
        let first = P256KeyPair()
        let second = P256KeyPair()
        let agreement = try first.agree(with: second.publicKey)

        let base = bytes(agreement.deriveKey(salt: salt, info: info))
        XCTAssertNotEqual(base, bytes(agreement.deriveKey(salt: salt, info: Data("other".utf8))))
        XCTAssertNotEqual(base, bytes(agreement.deriveKey(salt: Data("other".utf8), info: info)))
    }

    func testAnotherPeerGivesAnotherKey() throws {
        let first = P256KeyPair()
        let a = try first.agree(with: P256KeyPair().publicKey).deriveKey(salt: salt, info: info)
        let b = try P256KeyPair().agree(with: P256KeyPair().publicKey).deriveKey(salt: salt, info: info)
        XCTAssertNotEqual(bytes(a), bytes(b))
    }

    func testAPairAgreesOnce() throws {
        let pair = P256KeyPair()
        let peer = P256KeyPair()
        _ = try pair.agree(with: peer.publicKey)

        XCTAssertThrowsError(try pair.agree(with: peer.publicKey)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyAgreementFailed)
        }
    }

    func testAFailedAgreementAlsoEndsThePair() throws {
        let pair = P256KeyPair()
        let peer = P256KeyPair()
        XCTAssertThrowsError(try pair.agree(with: Data()))
        XCTAssertThrowsError(try pair.agree(with: peer.publicKey))
    }

    func testASliceOfALargerBufferIsAccepted() throws {
        let pair = P256KeyPair()
        let peer = P256KeyPair()
        let buffer = Data([0xAA, 0xBB]) + peer.publicKey + Data([0xCC])
        let slice = buffer[2..<(2 + P256KeyPair.publicKeyByteCount)]
        XCTAssertNoThrow(try pair.agree(with: slice))
    }

    func testBadPeerKeysAllFailWithTheSameError() throws {
        let valid = P256KeyPair().publicKey
        var offCurve = valid
        offCurve[offCurve.count - 1] ^= 0x01

        let cases: [String: Data] = [
            "empty": Data(),
            "raw x and y": valid.dropFirst(),
            "one byte long": valid + Data([0]),
            "compressed": Data([0x02]) + valid[1..<33],
            "prefix 0x02": Data([0x02]) + valid.dropFirst(),
            "hybrid prefix": Data([0x06]) + valid.dropFirst(),
            "all zero": Data(repeating: 0, count: 65),
            "off the curve": offCurve,
            "x25519 key": Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation,
        ]
        for (name, key) in cases {
            XCTAssertThrowsError(try P256KeyPair().agree(with: key), name) { error in
                XCTAssertEqual(error as? CryptoVaultError, .keyAgreementFailed, name)
            }
        }
    }
}
