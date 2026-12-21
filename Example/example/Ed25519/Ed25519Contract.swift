//
//  Ed25519Contract.swift
//  example
//
//  This file is the example app's own contract with its (imaginary) server
//  for Ed25519 signing.
//  CryptoVault does not know any of it: the library only signs and verifies
//  the bytes it is given. Your app defines its own labels, IDs and layouts,
//  and both sides of your protocol must build them byte for byte the same way.
//
//  The library owns the flow: key size, strict checks, key storage.
//  This app owns everything else, so another app can choose differently.
//
//  Ed25519Demo.swift runs the flow with the library.
//

import CryptoVault
import Foundation

// MARK: - Decisions this app made

/// The values this app picked. Another app can pick others: the library takes
/// each of them as a parameter and does not care which.
enum Ed25519Contract {
    /// Payload version. Neither side reads the suite from the message.
    static let version: UInt8 = 0x01

    /// Names the client key in the Keychain. One service, one key. The library
    /// has no key ID, so a rotation would use a new service name.
    static let loginService = "com.example.login-key"

    /// The largest message this app signs. The library enforces it.
    static let loginMaximumMessageByteCount = 4_096

    /// How long the server accepts an answer to its challenge, and how far the
    /// timestamp in a signed message may be from the server clock. The server
    /// enforces both, the library knows nothing about them.
    static let challengeLifetime: TimeInterval = 120
    static let freshnessWindow: TimeInterval = 120

    /// One label per flow, so a signature made for one flow never verifies in
    /// another.
    static let enrollLabel = "example/v1/ed25519-enroll"
    static let loginLabel = "example/v1/login"
    static let replyLabel = "example/v1/ed25519-reply"

    /// Which protection levels the server accepts. The level is the client's
    /// claim, not proof.
    static let acceptedProtections: [KeyProtection] = [.hardwareWrapped, .software]

    /// The identifier a real app takes from its server.
    static let demoIdentifier = Data("user-42".utf8)

    /// The decisions above, as lines for the result sheet. Built from the same
    /// constants, so the sheet cannot drift from the code.
    static var decisions: [String] {
        [
            "Public key: raw 32 bytes. Signature: 64 bytes",
            "Labels: \(enrollLabel); \(loginLabel); \(replyLabel)",
            "Signed message: label, key ID, identifier, challenge, timestamp, each length-prefixed",
            "Payload: version \(version), key ID (4 bytes), signature",
            "Challenge: single use, \(Int(challengeLifetime)) seconds, bound to the identifier and the label",
            "Freshness: timestamp within \(Int(freshnessWindow)) seconds of the server clock",
            "Key policy: accepts \(acceptedProtections.map { "\($0)" }.joined(separator: " and ")) keys. The level is the client's claim, not proof",
            "Size limit: \(loginMaximumMessageByteCount) bytes per signed message",
            "Not covered: who may enroll, attestation, rotation and revocation of keys",
        ]
    }

    /// The bytes that get signed. The layout is `SignedMessage`, with this
    /// contract's labels, so both sides build the same bytes.
    static func message(
        label: String, keyID: UInt32, identifier: Data, challenge: Data, timestamp: Date
    ) -> Data {
        SignedMessage.build(
            label: label, keyID: keyID, identifier: identifier, challenge: challenge, timestamp: timestamp
        )
    }

    /// What the client sends: `| version (1) | keyID (4) | signature (64) |`.
    static func payload(keyID: UInt32, signature: Data) -> Data {
        var data = Data([version])
        withUnsafeBytes(of: keyID.bigEndian) { data.append(contentsOf: $0) }
        data.append(signature)
        return data
    }

    static func parse(_ payload: Data) -> (keyID: UInt32, signature: Data)? {
        let payload = Data(payload)
        guard payload.count > 5, payload[0] == version else { return nil }
        let keyID = payload[1..<5].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        return (keyID, Data(payload[5...]))
    }
}
