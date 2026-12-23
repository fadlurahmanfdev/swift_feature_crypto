import XCTest

@testable import CryptoVault

final class RSAKeyCodecTests: XCTestCase {
    private struct Key: Decodable {
        let name: String
        let publicPKCS1, publicSPKI: String
    }

    private struct VectorFile: Decodable {
        let keys: [Key]
    }

    /// The 2048-bit key from `Vectors/rsa-v1.json`, made by OpenSSL:
    /// `30 82 01 0a | 02 82 01 01 00 <256 bytes> | 02 03 01 00 01`.
    private lazy var key2048: Key = {
        try! VectorLoader.load("rsa-v1", as: VectorFile.self).keys.first { $0.name == "rsa2048" }!
    }()

    private var pkcs1: [UInt8] { [UInt8](Data(hex: key2048.publicPKCS1)) }
    private var spki: [UInt8] { [UInt8](Data(hex: key2048.publicSPKI)) }

    private func accepts(_ bytes: [UInt8], _ encoding: CryptoVaultRSAPublicKeyEncoding = .pkcs1) -> Bool {
        RSAKeyCodec.publicKey(from: Data(bytes), encoding: encoding) != nil
    }

    func testTheOpenSSLKeysAreAccepted() {
        XCTAssertTrue(accepts(pkcs1))
        XCTAssertTrue(accepts(spki, .subjectPublicKeyInfo))
    }

    func testEncodingThenDecodingGivesTheSameKey() throws {
        let key = try XCTUnwrap(RSAKeyCodec.publicKey(from: Data(pkcs1), encoding: .pkcs1))
        for encoding in [CryptoVaultRSAPublicKeyEncoding.pkcs1, .subjectPublicKeyInfo] {
            let written = RSAKeyCodec.encode(key, as: encoding)
            XCTAssertEqual(RSAKeyCodec.publicKey(from: written, encoding: encoding), key)
        }
    }

    func testAKeyIsNotReadInTheOtherEncoding() {
        XCTAssertFalse(accepts(pkcs1, .subjectPublicKeyInfo))
        XCTAssertFalse(accepts(spki, .pkcs1))
    }

    func testTruncatedAndExtendedInputIsRefused() {
        XCTAssertFalse(accepts([]))
        for count in [1, 4, 10, pkcs1.count - 1] {
            XCTAssertFalse(accepts(Array(pkcs1.prefix(count))), "prefix of \(count) bytes")
        }
        XCTAssertFalse(accepts(pkcs1 + [0x00]), "a trailing byte")
        XCTAssertFalse(accepts(spki + [0x00], .subjectPublicKeyInfo), "a trailing byte in SPKI")
        XCTAssertFalse(accepts(Array(spki.dropLast()), .subjectPublicKeyInfo))
    }

    func testAnEvenModulusIsRefused() {
        var bytes = pkcs1
        bytes[bytes.count - 6] &= 0xFE  // the last byte of the modulus
        XCTAssertFalse(accepts(bytes))
    }

    func testAnExponentOtherThan65537IsRefused() {
        var bytes = pkcs1
        bytes[bytes.count - 1] = 0x03  // 65539
        XCTAssertFalse(accepts(bytes))
    }

    func testANonMinimalExponentIsRefused() {
        // 02 03 01 00 01  ->  02 04 00 01 00 01, and the outer length grows by one.
        var bytes = Array(pkcs1.dropLast(5)) + [0x02, 0x04, 0x00, 0x01, 0x00, 0x01]
        bytes[3] += 1
        XCTAssertFalse(accepts(bytes))
    }

    func testANonMinimalModulusIsRefused() {
        // Add a second leading zero: 02 82 01 01 00 .. -> 02 82 01 02 00 00 ..
        var bytes = Array(pkcs1.prefix(8)) + [0x00] + Array(pkcs1.dropFirst(8))
        bytes[3] += 1
        bytes[7] += 1
        XCTAssertFalse(accepts(bytes))
    }

    func testANegativeModulusIsRefused() {
        // Drop the sign byte: the top bit is set, so the integer is negative.
        var bytes = Array(pkcs1.prefix(8)) + Array(pkcs1.dropFirst(9))
        bytes[3] -= 1
        bytes[7] -= 1
        XCTAssertFalse(accepts(bytes))
    }

    func testANonMinimalLengthIsRefused() {
        // 30 82 01 0a  ->  30 83 00 01 0a: the long form for a length that needs fewer bytes.
        let bytes = [0x30, 0x83, 0x00, 0x01, 0x0A] + Array(pkcs1.dropFirst(4))
        XCTAssertFalse(accepts(bytes))
        // An indefinite length.
        XCTAssertFalse(accepts([0x30, 0x80] + Array(pkcs1.dropFirst(4)) + [0x00, 0x00]))
    }

    func testASubjectPublicKeyInfoWithAnotherAlgorithmIsRefused() {
        var bytes = spki
        let oidEnd = 4 + 2 + 2 + 9  // outer header, inner sequence header, OID header, OID body
        bytes[oidEnd - 1] = 0x0B  // sha256WithRSAEncryption
        XCTAssertFalse(accepts(bytes, .subjectPublicKeyInfo))
    }

    func testASubjectPublicKeyInfoWithoutNullParametersIsRefused() {
        // Remove 05 00 and shorten the two lengths that contain it.
        var bytes = spki
        bytes.removeSubrange((4 + 2 + 11)..<(4 + 2 + 13))
        bytes[3] -= 2
        bytes[5] -= 2
        XCTAssertFalse(accepts(bytes, .subjectPublicKeyInfo))
    }

    func testASubjectPublicKeyInfoWithUnusedBitsIsRefused() {
        var bytes = spki
        let bitStringBody = 4 + 15 + 4  // outer header, algorithm, bit string tag and long length
        XCTAssertEqual(bytes[bitStringBody], 0x00)
        bytes[bitStringBody] = 0x01
        XCTAssertFalse(accepts(bytes, .subjectPublicKeyInfo))
    }

    func testTheSizeRangeIsEnforced() throws {
        let sizes = [(2040, false), (2048, true), (3072, true), (4096, true), (4104, false)]
        for (bitCount, expected) in sizes {
            // A modulus with the top bit set, an odd last byte and the right length.
            let modulus = [UInt8(0x00), 0x80] + [UInt8](repeating: 0x11, count: bitCount / 8 - 2) + [0x01]
            let integer = der(0x02, modulus)
            let exponent = der(0x02, [0x01, 0x00, 0x01])
            let key = der(0x30, integer + exponent)
            XCTAssertEqual(accepts(key), expected, "\(bitCount) bits")
        }
    }

    func testTheModulusSizeIsMeasuredInBitsNotBytes() throws {
        // 2049 bits: the top byte is 0x01.
        let modulus = [UInt8(0x01)] + [UInt8](repeating: 0x11, count: 255) + [0x01]
        let key = der(0x30, der(0x02, modulus) + der(0x02, [0x01, 0x00, 0x01]))
        let parsed = try XCTUnwrap(RSAKeyCodec.publicKey(from: Data(key), encoding: .pkcs1))
        XCTAssertEqual(parsed.modulusBitCount, 2049)
        XCTAssertEqual(parsed.modulusByteCount, 257)
    }

    private func der(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        var out = [tag]
        if content.count < 0x80 {
            out.append(UInt8(content.count))
        } else if content.count < 0x100 {
            out += [0x81, UInt8(content.count)]
        } else {
            out += [0x82, UInt8(content.count >> 8), UInt8(content.count & 0xFF)]
        }
        return out + content
    }
}
