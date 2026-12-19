import CryptoKit
import XCTest

@testable import CryptoVault

final class Ed25519VerificationTests: XCTestCase {
    private struct SignatureVector: Decodable {
        let name, seed, publicKey, message, signature: String
    }

    private struct RejectedVector: Decodable {
        let name, publicKey, message, signature: String
    }

    private struct VectorFile: Decodable {
        let signatures: [SignatureVector]
        let rejectedSignatures: [RejectedVector]
    }

    private func vectors() throws -> VectorFile {
        try VectorLoader.load("ed25519-v1", as: VectorFile.self)
    }

    func testEveryValidVectorVerifies() throws {
        for vector in try vectors().signatures {
            XCTAssertTrue(
                Ed25519Verification.isValid(
                    signature: Data(hex: vector.signature),
                    message: Data(hex: vector.message),
                    publicKey: Data(hex: vector.publicKey)
                ),
                vector.name
            )
        }
    }

    /// The strict profile rejects every entry, including the ones a lax
    /// library would accept (S + L, small-order keys, non-canonical keys).
    func testEveryRejectedVectorIsRejected() throws {
        let rejected = try vectors().rejectedSignatures
        XCTAssertGreaterThanOrEqual(rejected.count, 25)
        for vector in rejected {
            XCTAssertFalse(
                Ed25519Verification.isValid(
                    signature: Data(hex: vector.signature),
                    message: Data(hex: vector.message),
                    publicKey: Data(hex: vector.publicKey)
                ),
                vector.name
            )
        }
    }

    func testScalarRange() {
        let order = [UInt8](Data(hex: "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"))

        XCTAssertFalse(Ed25519Verification.isScalarBelowGroupOrder(order), "S = L")
        XCTAssertFalse(Ed25519Verification.isScalarBelowGroupOrder([UInt8](repeating: 0xff, count: 32)))

        var oneLess = order
        oneLess[0] &-= 1
        XCTAssertTrue(Ed25519Verification.isScalarBelowGroupOrder(oneLess), "S = L - 1")

        XCTAssertTrue(Ed25519Verification.isScalarBelowGroupOrder([UInt8](repeating: 0, count: 32)))
        XCTAssertFalse(Ed25519Verification.isScalarBelowGroupOrder([UInt8](repeating: 0, count: 31)))
    }

    func testBlocklistRejectsSmallOrderPointsWithBothSignBits() {
        let bases = [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        ]
        for base in bases {
            for signBit: UInt8 in [0x00, 0x80] {
                var point = [UInt8](Data(hex: base))
                point[31] |= signBit
                XCTAssertFalse(Ed25519Verification.isAcceptablePoint(point), "\(point.map { String(format: "%02x", $0) }.joined())")
            }
        }
    }

    func testNonCanonicalEncodingsAreRejected() {
        // y = p, p + 1 and 2^255 - 1
        for hex in [
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ] {
            XCTAssertFalse(Ed25519Verification.isAcceptablePoint([UInt8](Data(hex: hex))), hex)
        }
    }

    func testOrdinaryPublicKeyIsAcceptable() throws {
        let key = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        XCTAssertTrue(Ed25519Verification.isAcceptablePoint([UInt8](key)))
    }

    func testWrongLengthsAreRejectedWithoutTrapping() {
        XCTAssertFalse(Ed25519Verification.isValid(signature: Data(), message: Data(), publicKey: Data()))
        XCTAssertFalse(Ed25519Verification.isAcceptablePoint([]))
        XCTAssertFalse(Ed25519Verification.isAcceptablePoint([UInt8](repeating: 1, count: 33)))
    }
}
