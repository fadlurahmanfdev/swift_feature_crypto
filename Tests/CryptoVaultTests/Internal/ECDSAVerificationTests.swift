import XCTest

@testable import CryptoVault

final class ECDSAVerificationTests: XCTestCase {
    private let r = Data(repeating: 0x11, count: 32)

    private func raw(s: String) -> Data { r + Data(hex: s) }

    func testRangeChecks() {
        let order = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
        let belowOrder = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550"
        let one = String(repeating: "00", count: 31) + "01"

        XCTAssertTrue(ECDSAVerification.isInRange(raw(s: one)))
        XCTAssertTrue(ECDSAVerification.isInRange(raw(s: belowOrder)))
        XCTAssertFalse(ECDSAVerification.isInRange(raw(s: order)))
        XCTAssertFalse(ECDSAVerification.isInRange(raw(s: String(repeating: "00", count: 32))))
        XCTAssertFalse(ECDSAVerification.isInRange(Data(count: 32) + Data(hex: one)))
        XCTAssertFalse(ECDSAVerification.isInRange(Data(hex: order) + Data(hex: one)))
        XCTAssertFalse(ECDSAVerification.isInRange(Data(count: 63)))
        XCTAssertFalse(ECDSAVerification.isInRange(Data(count: 65)))
    }

    /// The boundary of the lower half: `(n - 1) / 2` is low and the next
    /// integer is not.
    func testLowSBoundary() {
        let half = "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8"
        let aboveHalf = "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a9"

        XCTAssertTrue(ECDSAVerification.isLowS(raw(s: half)))
        XCTAssertFalse(ECDSAVerification.isLowS(raw(s: aboveHalf)))
        XCTAssertFalse(ECDSAVerification.isLowS(Data(count: 10)))
    }

    /// `n - (n + 1) / 2 = (n - 1) / 2`, so the first high value maps to the
    /// largest low value, and a low value stays as it is.
    func testLowSNormalizationMapsTheTwinAndLeavesLowValuesAlone() {
        let half = "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8"
        let aboveHalf = "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a9"
        let largest = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550"
        let one = String(repeating: "00", count: 31) + "01"

        XCTAssertEqual(ECDSAVerification.lowS(raw(s: aboveHalf)), raw(s: half))
        XCTAssertEqual(ECDSAVerification.lowS(raw(s: largest)), raw(s: one))
        XCTAssertEqual(ECDSAVerification.lowS(raw(s: half)), raw(s: half))
        XCTAssertEqual(ECDSAVerification.lowS(raw(s: one)), raw(s: one))
    }

    func testSignatureEncodingRoundTrip() throws {
        // r and s with a leading zero byte, with the top bit set, and short.
        let cases = [
            Data(hex: "00" + String(repeating: "11", count: 31)) + Data(hex: "ff" + String(repeating: "22", count: 31)),
            Data(count: 31) + Data([1]) + Data(count: 31) + Data([2]),
            Data(hex: "80" + String(repeating: "00", count: 31)) + Data(hex: "7f" + String(repeating: "ff", count: 31)),
        ]
        for raw in cases {
            let der = try XCTUnwrap(ECDSAVerification.encode(raw: raw, as: .der))
            XCTAssertEqual(ECDSAVerification.rawSignature(from: der, encoding: .der), raw)
            XCTAssertEqual(ECDSAVerification.rawSignature(from: raw, encoding: .raw), raw)
        }
    }

    func testPublicKeyEncodingsConvertOnce() throws {
        let signer = try ECDSASigner(
            configuration: ECDSAConfiguration(
                service: "t", requireHardware: false, maximumMessageByteCount: 8,
                format: ECDSAFormat(publicKey: .subjectPublicKeyInfo, signature: .raw, twin: .acceptBoth)
            ),
            store: InMemoryECDSAKeyStore()
        )
        let info = try signer.generateKey()
        XCTAssertEqual(info.publicKey.count, 91)
        let x963 = try XCTUnwrap(ECDSAKeyEncoding.publicKey(from: info.publicKey, encoding: .subjectPublicKeyInfo))
            .x963Representation
        XCTAssertEqual(x963.count, 65)
        XCTAssertEqual(x963.first, 0x04)
        XCTAssertNil(ECDSAKeyEncoding.publicKey(from: info.publicKey, encoding: .x963))
        XCTAssertNil(ECDSAKeyEncoding.publicKey(from: x963, encoding: .subjectPublicKeyInfo))
    }
}
