import XCTest

@testable import CryptoVault

/// Known answers from outside sources (RFC 6979, Project Wycheproof, OpenSSL).
/// Every platform runs the same file. `CryptoVaultECDSAV2` reads DER signatures
/// and 65-byte public keys, so only the DER cases run here.
final class ECDSAVectorTests: XCTestCase {
    private struct SignatureTest: Decodable {
        let name, message, signature, encoding: String
    }

    private struct Group: Decodable {
        let publicKey: String
        let valid, rejected: [SignatureTest]
    }

    private struct VectorFile: Decodable {
        let groups: [Group]
    }

    private func groups() throws -> [Group] {
        try VectorLoader.load("ecdsa-p256-v1", as: VectorFile.self).groups
    }

    private func verify(_ test: SignatureTest, _ group: Group) throws {
        try CryptoVaultECDSAV2.verify(
            Data(hex: test.signature), for: Data(hex: test.message), publicKey: Data(hex: group.publicKey)
        )
    }

    func testEveryValidDERVectorVerifies() throws {
        var count = 0
        for group in try groups() {
            for test in group.valid where test.encoding == "der" {
                XCTAssertNoThrow(try verify(test, group), test.name)
                count += 1
            }
        }
        XCTAssertGreaterThan(count, 0)
    }

    func testEveryRejectedDERVectorThrowsTheSameError() throws {
        var count = 0
        for group in try groups() {
            for test in group.rejected where test.encoding == "der" {
                XCTAssertThrowsError(try verify(test, group), test.name) {
                    XCTAssertEqual($0 as? CryptoVaultError, .verificationFailed, test.name)
                }
                count += 1
            }
        }
        XCTAssertGreaterThan(count, 0)
    }
}
