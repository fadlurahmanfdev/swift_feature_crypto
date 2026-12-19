import XCTest

@testable import CryptoVault

final class SignedMessageTests: XCTestCase {
    private struct MessageVector: Decodable {
        let name, label, identifier, challenge, content, encoded: String
        let keyID: UInt32
        let timestamp: UInt64
    }

    private struct VectorFile: Decodable {
        let signedMessages: [MessageVector]
    }

    private func configuration(
        label: String = "example/v1/login",
        keyID: UInt32 = 1,
        identifier: Data = Data("user-42".utf8),
        challenge: Data = Data([1, 2, 3, 4]),
        timestamp: Date = Date(timeIntervalSince1970: 1_700_000_000),
        content: Data = Data("approve".utf8)
    ) -> SignedMessageConfiguration {
        SignedMessageConfiguration(
            label: label, keyID: keyID, identifier: identifier,
            challenge: challenge, timestamp: timestamp, content: content
        )
    }

    func testMatchesTheSharedVectors() throws {
        let vectors = try VectorLoader.load("ed25519-v1", as: VectorFile.self).signedMessages
        XCTAssertGreaterThanOrEqual(vectors.count, 3)
        for vector in vectors {
            let built = try SignedMessage.build(
                SignedMessageConfiguration(
                    label: vector.label,
                    keyID: vector.keyID,
                    identifier: Data(hex: vector.identifier),
                    challenge: Data(hex: vector.challenge),
                    timestamp: Date(timeIntervalSince1970: TimeInterval(vector.timestamp)),
                    content: Data(hex: vector.content)
                )
            )
            XCTAssertEqual(built, Data(hex: vector.encoded), vector.name)
        }
    }

    func testStartsWithTheFormatVersion() throws {
        XCTAssertEqual(try SignedMessage.build(configuration()).first, SignedMessage.formatVersion)
    }

    func testEveryFieldChangesTheBytes() throws {
        let base = try SignedMessage.build(configuration())
        let changed = [
            configuration(label: "example/v1/other"),
            configuration(keyID: 2),
            configuration(identifier: Data("user-43".utf8)),
            configuration(challenge: Data([1, 2, 3, 5])),
            configuration(timestamp: Date(timeIntervalSince1970: 1_700_000_001)),
            configuration(content: Data("approvf".utf8)),
        ]
        for configuration in changed {
            XCTAssertNotEqual(try SignedMessage.build(configuration), base)
        }
    }

    /// Length prefixes make concatenation unambiguous: moving a byte from one
    /// field to the next must change the message.
    func testMovingBytesBetweenFieldsChangesTheMessage() throws {
        let a = try SignedMessage.build(configuration(identifier: Data("ab".utf8), challenge: Data("c".utf8)))
        let b = try SignedMessage.build(configuration(identifier: Data("a".utf8), challenge: Data("bc".utf8)))
        XCTAssertNotEqual(a, b)
    }

    func testSubSecondTimestampIsTruncated() throws {
        let whole = try SignedMessage.build(configuration(timestamp: Date(timeIntervalSince1970: 100)))
        let fraction = try SignedMessage.build(configuration(timestamp: Date(timeIntervalSince1970: 100.9)))
        XCTAssertEqual(whole, fraction)
    }

    func testInvalidFieldsAreRejected() {
        let invalid = [
            configuration(label: ""),
            configuration(label: String(repeating: "a", count: 65_536)),
            configuration(identifier: Data()),
            configuration(challenge: Data()),
            configuration(timestamp: Date(timeIntervalSince1970: -1)),
            configuration(timestamp: Date.distantPast),
        ]
        for configuration in invalid {
            XCTAssertThrowsError(try SignedMessage.build(configuration)) { error in
                XCTAssertEqual(error as? CryptoVaultError, .invalidConfiguration)
            }
        }
    }

    func testLongestAllowedLabelIsAccepted() throws {
        XCTAssertNoThrow(try SignedMessage.build(configuration(label: String(repeating: "a", count: 65_535))))
    }

    func testOversizedMessageIsRejected() {
        let content = Data(count: SignedMessage.maximumByteCount)
        XCTAssertThrowsError(try SignedMessage.build(configuration(content: content))) { error in
            XCTAssertEqual(error as? CryptoVaultError, .messageTooLarge)
        }
    }

    func testMessageJustUnderTheLimitIsAccepted() throws {
        let overhead = try SignedMessage.build(configuration(content: Data())).count
        let content = Data(count: SignedMessage.maximumByteCount - overhead)
        XCTAssertEqual(try SignedMessage.build(configuration(content: content)).count, SignedMessage.maximumByteCount)
    }
}
