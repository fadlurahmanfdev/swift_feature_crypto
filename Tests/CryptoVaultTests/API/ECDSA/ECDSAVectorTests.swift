import XCTest

@testable import CryptoVault

/// Known answers from outside sources (RFC 6979, Project Wycheproof, OpenSSL).
/// Every platform runs the same file.
final class ECDSAVectorTests: XCTestCase {
    private struct SignatureTest: Decodable {
        let name, message, signature, encoding: String
        let lowS: Bool?
    }

    private struct Group: Decodable {
        let source, publicKey, publicKeySpki: String
        let valid, rejected: [SignatureTest]
    }

    private struct RejectedKey: Decodable {
        let name, publicKeySpki: String
    }

    private struct VectorFile: Decodable {
        let groups: [Group]
        let rejectedPublicKeys: [RejectedKey]
    }

    private func vectors() throws -> VectorFile {
        try VectorLoader.load("ecdsa-p256-v1", as: VectorFile.self)
    }

    private func encoding(_ test: SignatureTest) -> ECDSASignatureEncoding {
        test.encoding == "der" ? .der : .raw
    }

    private func keys(_ group: Group) -> [(ECDSAPublicKeyEncoding, Data)] {
        [(.x963, Data(hex: group.publicKey)), (.subjectPublicKeyInfo, Data(hex: group.publicKeySpki))]
    }

    func testTheFileHasTheExpectedShape() throws {
        let file = try vectors()
        XCTAssertGreaterThan(file.groups.flatMap(\.valid).count, 300)
        XCTAssertGreaterThan(file.groups.flatMap(\.rejected).count, 300)
        XCTAssertGreaterThan(file.rejectedPublicKeys.count, 40)
        XCTAssertTrue(file.groups.flatMap(\.valid).contains { $0.lowS == false }, "high-s vectors exist")
    }

    func testEveryValidVectorVerifiesUnderBothKeyEncodings() throws {
        for group in try vectors().groups {
            for test in group.valid {
                for (keyEncoding, key) in keys(group) {
                    let format = ECDSAFormat(publicKey: keyEncoding, signature: encoding(test), twin: .acceptBoth)
                    XCTAssertNoThrow(
                        try ECDSAVerifier.verify(
                            Data(hex: test.signature), for: Data(hex: test.message), publicKey: key, format: format
                        ),
                        "\(test.name) (\(keyEncoding))"
                    )
                }
            }
        }
    }

    /// Under `requireLowS` a vector verifies when its `s` is low, and only then.
    func testTheLowSPolicyFollowsTheLowSFlag() throws {
        for group in try vectors().groups {
            for test in group.valid {
                let format = ECDSAFormat(publicKey: .x963, signature: encoding(test), twin: .requireLowS)
                let result = Result {
                    try ECDSAVerifier.verify(
                        Data(hex: test.signature), for: Data(hex: test.message),
                        publicKey: Data(hex: group.publicKey), format: format
                    )
                }
                switch result {
                case .success: XCTAssertEqual(test.lowS, true, test.name)
                case .failure(let error):
                    XCTAssertEqual(test.lowS, false, test.name)
                    XCTAssertEqual(error as? CryptoVaultError, .verificationFailed, test.name)
                }
            }
        }
    }

    func testEveryRejectedVectorThrowsTheSameError() throws {
        for group in try vectors().groups {
            for test in group.rejected {
                for twin in [ECDSATwinPolicy.acceptBoth, .requireLowS] {
                    let format = ECDSAFormat(publicKey: .subjectPublicKeyInfo, signature: encoding(test), twin: twin)
                    XCTAssertThrowsError(
                        try ECDSAVerifier.verify(
                            Data(hex: test.signature), for: Data(hex: test.message),
                            publicKey: Data(hex: group.publicKeySpki), format: format
                        ),
                        test.name
                    ) { XCTAssertEqual($0 as? CryptoVaultError, .verificationFailed, test.name) }
                }
            }
        }
    }

    /// A good signature under a bad key must fail, and the same signature
    /// under the good key must pass, so the failure comes from the key.
    func testEveryRejectedPublicKeyThrowsTheSameError() throws {
        let file = try vectors()
        let group = try XCTUnwrap(file.groups.first { $0.source.hasPrefix("RFC 6979") })
        let test = try XCTUnwrap(group.valid.first { $0.encoding == "der" })
        let format = ECDSAFormat(publicKey: .subjectPublicKeyInfo, signature: .der, twin: .acceptBoth)
        let signature = Data(hex: test.signature), message = Data(hex: test.message)

        XCTAssertNoThrow(try ECDSAVerifier.verify(
            signature, for: message, publicKey: Data(hex: group.publicKeySpki), format: format
        ))
        for key in file.rejectedPublicKeys {
            XCTAssertThrowsError(
                try ECDSAVerifier.verify(signature, for: message, publicKey: Data(hex: key.publicKeySpki), format: format),
                key.name
            ) { XCTAssertEqual($0 as? CryptoVaultError, .verificationFailed, key.name) }
        }
    }
}
