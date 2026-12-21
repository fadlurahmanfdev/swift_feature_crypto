import XCTest

@testable import CryptoVault

final class StoredRSAKeyRecordTests: XCTestCase {
    private struct Key: Decodable {
        let name: String
        let publicPKCS1: String
    }

    private struct VectorFile: Decodable {
        let keys: [Key]
    }

    private lazy var publicKey: Data = {
        let key = try! VectorLoader.load("rsa-v1", as: VectorFile.self).keys.first { $0.name == "rsa2048" }!
        return Data(hex: key.publicPKCS1)
    }()

    private func record(protection: KeyProtection = .hardwareWrapped) -> StoredRSAKeyRecord {
        StoredRSAKeyRecord(protection: protection, publicKey: publicKey, keyData: Data(repeating: 7, count: 40))
    }

    func testARecordRoundTrips() {
        for protection in [KeyProtection.software, .hardwareWrapped] {
            let original = record(protection: protection)
            XCTAssertEqual(StoredRSAKeyRecord(encoded: original.encoded), original)
        }
    }

    func testTheLayoutIsFixed() {
        let encoded = record(protection: .software).encoded
        XCTAssertEqual(Array(encoded.prefix(4)), [0x01, 0x00, UInt8(publicKey.count >> 8), UInt8(publicKey.count & 0xFF)])
        XCTAssertEqual(encoded.count, 4 + publicKey.count + 40)
    }

    func testAMalformedRecordIsRefused() {
        let good = [UInt8](record().encoded)
        let cases: [(String, [UInt8])] = [
            ("empty", []),
            ("header only", Array(good.prefix(4))),
            ("another version", [0x02] + good.dropFirst()),
            ("unknown protection", [good[0], 0x09] + good.dropFirst(2)),
            ("public key length zero", [good[0], good[1], 0, 0] + good.dropFirst(4)),
            ("public key length past the end", [good[0], good[1], 0xFF, 0xFF] + good.dropFirst(4)),
            ("no wrapped key", Array(good.prefix(4 + publicKey.count))),
            ("a public key that is not valid", Array(good.prefix(4)) + [UInt8](repeating: 0x01, count: publicKey.count) + Array(good.suffix(40))),
        ]
        for (name, bytes) in cases {
            XCTAssertNil(StoredRSAKeyRecord(encoded: Data(bytes)), name)
        }
    }

    func testTheRecordOfAnotherSchemeIsNotRead() {
        // An Ed25519 record starts with the same version byte.
        let ed25519 = StoredKeyRecord(
            protection: .hardwareWrapped, publicKey: Data(repeating: 1, count: 32), keyData: Data(repeating: 2, count: 80)
        )
        XCTAssertNil(StoredRSAKeyRecord(encoded: ed25519.encoded))
    }

    /// Keys already installed are found by these tags. Renaming one orphans
    /// the key and makes its private key unrecoverable.
    func testTheWrappingKeyTagsAreFixed() {
        XCTAssertEqual(
            KeychainWrappingKeyVault(service: "svc", name: KeychainRSAKeyVault.Purpose.signing.name).tag,
            Data("svc.rsa-signing.wrap".utf8)
        )
        XCTAssertEqual(
            KeychainWrappingKeyVault(service: "svc", name: KeychainRSAKeyVault.Purpose.unwrapping.name).tag,
            Data("svc.rsa-unwrapping.wrap".utf8)
        )
    }
}
