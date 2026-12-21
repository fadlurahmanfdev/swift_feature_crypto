import CryptoKit
import XCTest

@testable import CryptoVault

final class ECDSAVerifierTests: XCTestCase {
    private let derFormat = ECDSAFormat(publicKey: .subjectPublicKeyInfo, signature: .der, twin: .acceptBoth)
    private let rawFormat = ECDSAFormat(publicKey: .x963, signature: .raw, twin: .acceptBoth)

    private func signed() throws -> (key: P256.Signing.PrivateKey, message: Data, signature: P256.Signing.ECDSASignature) {
        let key = P256.Signing.PrivateKey()
        let message = Data("message".utf8)
        return (key, message, try key.signature(for: message))
    }

    func testRawAndDerSignaturesVerify() throws {
        let (key, message, signature) = try signed()
        XCTAssertNoThrow(try ECDSAVerifier.verify(
            signature.rawRepresentation, for: message, publicKey: key.publicKey.x963Representation, format: rawFormat
        ))
        XCTAssertNoThrow(try ECDSAVerifier.verify(
            signature.derRepresentation, for: message, publicKey: key.publicKey.derRepresentation, format: derFormat
        ))
    }

    func testWrongKeyChangedByteAndWrongLengthsThrow() throws {
        let (key, message, signature) = try signed()
        let publicKey = key.publicKey.x963Representation
        let otherKey = P256.Signing.PrivateKey().publicKey.x963Representation
        let raw = signature.rawRepresentation
        var changed = message
        changed[0] ^= 1
        var changedSignature = raw
        changedSignature[10] ^= 1

        func check(_ signature: Data, _ message: Data, _ key: Data, _ line: UInt = #line) {
            XCTAssertThrowsError(
                try ECDSAVerifier.verify(signature, for: message, publicKey: key, format: rawFormat), line: line
            ) { XCTAssertEqual($0 as? CryptoVaultError, .verificationFailed, line: line) }
        }
        check(raw, message, otherKey)
        check(raw, changed, publicKey)
        check(changedSignature, message, publicKey)
        check(raw.dropLast(), message, publicKey)
        check(raw + [0], message, publicKey)
        check(raw, message, publicKey.dropLast())
        check(raw, message, publicKey + [0])
        check(Data(), message, publicKey)
        check(raw, message, Data())
    }

    func testDerWithTrailingByteOrWrongFormIsRejected() throws {
        let (key, message, signature) = try signed()
        let publicKey = key.publicKey.derRepresentation
        XCTAssertThrowsError(try ECDSAVerifier.verify(
            signature.derRepresentation + [0], for: message, publicKey: publicKey, format: derFormat
        ))
        // A raw signature where DER is agreed, and the other way round.
        XCTAssertThrowsError(try ECDSAVerifier.verify(
            signature.rawRepresentation, for: message, publicKey: publicKey, format: derFormat
        ))
        XCTAssertThrowsError(try ECDSAVerifier.verify(
            signature.derRepresentation, for: message, publicKey: key.publicKey.x963Representation, format: rawFormat
        ))
    }

    func testRAndSOutOfRangeAreRejected() throws {
        let (key, message, signature) = try signed()
        let publicKey = key.publicKey.x963Representation
        let raw = signature.rawRepresentation
        let order = Data(hex: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
        let zero = Data(count: 32)

        for bad in [
            zero + raw.suffix(32), raw.prefix(32) + zero,
            order + raw.suffix(32), raw.prefix(32) + order,
            Data(repeating: 0xff, count: 64),
        ] {
            XCTAssertThrowsError(try ECDSAVerifier.verify(bad, for: message, publicKey: publicKey, format: rawFormat))
        }
    }

    func testTheTwinSignatureFollowsThePolicy() throws {
        let (key, message, signature) = try signed()
        let publicKey = key.publicKey.x963Representation
        let low = ECDSAVerification.lowS(signature.rawRepresentation)
        // The other form of the same signature: replace s with n - s.
        let order = Data(hex: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
        let twin = low.prefix(32) + subtract(order, low.suffix(32))
        XCTAssertTrue(ECDSAVerification.isLowS(low))
        XCTAssertFalse(ECDSAVerification.isLowS(twin))

        let acceptBoth = rawFormat
        let requireLowS = ECDSAFormat(publicKey: .x963, signature: .raw, twin: .requireLowS)
        XCTAssertNoThrow(try ECDSAVerifier.verify(low, for: message, publicKey: publicKey, format: acceptBoth))
        XCTAssertNoThrow(try ECDSAVerifier.verify(twin, for: message, publicKey: publicKey, format: acceptBoth))
        XCTAssertNoThrow(try ECDSAVerifier.verify(low, for: message, publicKey: publicKey, format: requireLowS))
        XCTAssertThrowsError(try ECDSAVerifier.verify(twin, for: message, publicKey: publicKey, format: requireLowS)) {
            XCTAssertEqual($0 as? CryptoVaultError, .verificationFailed)
        }
    }

    func testBadPublicKeysAreRejected() throws {
        let (key, message, signature) = try signed()
        let x963 = key.publicKey.x963Representation
        var offCurve = x963
        offCurve[64] ^= 1
        let infinity = Data([0x00])
        let zeroPoint = Data([0x04]) + Data(count: 64)
        let otherCurve = P384.Signing.PrivateKey().publicKey.derRepresentation

        for bad in [offCurve, infinity, zeroPoint, key.publicKey.compressedRepresentation, key.publicKey.rawRepresentation] {
            XCTAssertThrowsError(try ECDSAVerifier.verify(
                signature.rawRepresentation, for: message, publicKey: bad, format: rawFormat
            ))
        }
        XCTAssertThrowsError(try ECDSAVerifier.verify(
            signature.derRepresentation, for: message, publicKey: otherCurve, format: derFormat
        ))
    }

    func testDataSlicesVerify() throws {
        let (key, message, signature) = try signed()
        let padded = Data([9, 9]) + signature.rawRepresentation
        XCTAssertNoThrow(try ECDSAVerifier.verify(
            padded.dropFirst(2), for: message, publicKey: key.publicKey.x963Representation, format: rawFormat
        ))
    }

    /// Two parties each sign and each verify the other's signature.
    func testEitherPartyCanSignAndVerify() throws {
        let configuration = ECDSAConfiguration(
            service: "test", requireHardware: false, maximumMessageByteCount: 1_024, format: derFormat
        )
        let first = try ECDSASigner(configuration: configuration, store: InMemoryECDSAKeyStore())
        let second = try ECDSASigner(configuration: configuration, store: InMemoryECDSAKeyStore())
        let firstKey = try first.generateKey().publicKey
        let secondKey = try second.generateKey().publicKey

        let message = Data("hello".utf8)
        try ECDSAVerifier.verify(try first.sign(message), for: message, publicKey: firstKey, format: derFormat)
        try ECDSAVerifier.verify(try second.sign(message), for: message, publicKey: secondKey, format: derFormat)

        XCTAssertThrowsError(
            try ECDSAVerifier.verify(try first.sign(message), for: message, publicKey: secondKey, format: derFormat)
        )
    }

    private func subtract(_ a: Data, _ b: Data) -> Data {
        var result = [UInt8](repeating: 0, count: 32)
        var borrow = 0
        for index in stride(from: 31, through: 0, by: -1) {
            var value = Int(a[a.startIndex + index]) - Int(b[b.startIndex + index]) - borrow
            if value < 0 { value += 256; borrow = 1 } else { borrow = 0 }
            result[index] = UInt8(value)
        }
        return Data(result)
    }
}
