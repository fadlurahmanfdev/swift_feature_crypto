//
//  ECDSAContract.swift
//  example
//
//  This file is the example app's own contract for ECDSA P-256 signing.
//  CryptoVault does not know any of it. The library fixes the curve and the
//  hash, signs the bytes it is given and verifies them. This app decides the
//  encodings, the twin policy, what the signed bytes hold, what the payload
//  looks like, how long a challenge lives, and which keys it accepts.
//
//  ECDSADemo.swift runs both parties with the library.
//

import CryptoKit
import CryptoVault
import Foundation

// MARK: - Decisions this app made

enum ECDSAContract {
    /// Payload version. Neither side reads the suite from the message.
    static let version: UInt8 = 0x01

    /// Names the two keys in the Keychain. One service, one key.
    static let deviceService = "com.example.ecdsa-device-key"
    static let registryService = "com.example.ecdsa-registry-key"

    /// The encodings and the twin policy. Every party uses this one format.
    static let format = ECDSAFormat(publicKey: .subjectPublicKeyInfo, signature: .der, twin: .acceptBoth)

    /// The same encodings under the stricter twin policy. Only the rejected
    /// signatures demo uses it, to show what the policy changes.
    static let strictFormat = ECDSAFormat(publicKey: .subjectPublicKeyInfo, signature: .der, twin: .requireLowS)

    static let maximumMessageByteCount = 4_096

    /// How long the registry accepts an answer to its challenge, and how far
    /// the timestamp in a signed message may be from the registry clock.
    static let challengeLifetime: TimeInterval = 120
    static let freshnessWindow: TimeInterval = 120

    /// One label per flow, so a signature made for one flow never verifies in
    /// another.
    static let enrollLabel = "example/v1/ecdsa-enroll"
    static let loginLabel = "example/v1/ecdsa-login"
    static let replyLabel = "example/v1/ecdsa-reply"

    /// Which protection levels the registry accepts. A real app can accept
    /// only hardware for a high-value flow, and ask for key attestation when
    /// it needs proof instead of the device's own claim.
    static let acceptedProtections: [KeyProtection] = [.hardware, .software]

    static let demoIdentifier = Data("user-42".utf8)

    /// The decisions above, as lines for the result sheet. Built from the same
    /// constants, so the sheet cannot drift from the code.
    static var decisions: [String] {
        [
            "Public key: SubjectPublicKeyInfo (DER). Signature: DER. Twin policy: accept both",
            "Labels: \(enrollLabel); \(loginLabel); \(replyLabel)",
            "Signed message: label, key ID, identifier, challenge, timestamp, each length-prefixed",
            "Payload: version \(version), key ID (4 bytes), signature",
            "Challenge: single use, \(Int(challengeLifetime)) seconds, bound to the identifier and the label",
            "Freshness: timestamp within \(Int(freshnessWindow)) seconds of the registry clock",
            "Key policy: accepts \(acceptedProtections.map { "\($0)" }.joined(separator: " and ")) keys. The level is the device's claim, not proof",
            "Size limit: \(maximumMessageByteCount) bytes per signed message",
            "Not covered: who may enroll, attestation, rotation and revocation of keys",
        ]
    }

    /// The bytes that get signed:
    ///
    ///     | len(label) (4) | label | keyID (4) | len(identifier) (4) | identifier
    ///     | len(challenge) (4) | challenge | timestamp (8) |
    ///
    /// Integers are big-endian and every variable field is length-prefixed, so
    /// two different messages can never produce the same bytes. Both sides
    /// build it from their own state.
    static func message(
        label: String,
        keyID: UInt32,
        identifier: Data,
        challenge: Data,
        timestamp: Date
    ) -> Data {
        var data = Data()
        append(Data(label.utf8), to: &data)
        append(keyID, to: &data)
        append(identifier, to: &data)
        append(challenge, to: &data)
        append(UInt64(max(0, timestamp.timeIntervalSince1970)), to: &data)
        return data
    }

    /// What the device sends: `| version (1) | keyID (4) | signature (rest) |`.
    static func payload(keyID: UInt32, signature: Data) -> Data {
        var data = Data([version])
        append(keyID, to: &data)
        data.append(signature)
        return data
    }

    static func parse(_ payload: Data) -> (keyID: UInt32, signature: Data)? {
        let payload = Data(payload)
        guard payload.count > 5, payload[0] == version else { return nil }
        let keyID = payload[1..<5].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        return (keyID, payload[5...])
    }

    /// Both forms of one DER signature: the lower `s` and its twin. An
    /// attacker, or a signer of another library, can produce the other form
    /// without the key, so a signature is never an ID.
    static func twinForms(ofDER der: Data) throws -> (low: Data, high: Data) {
        let raw = try P256.Signing.ECDSASignature(derRepresentation: der).rawRepresentation
        let s = [UInt8](raw.suffix(32))
        let order = [UInt8](Data(hexString: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"))

        var other = [UInt8](repeating: 0, count: 32)
        var borrow = 0
        for index in stride(from: 31, through: 0, by: -1) {
            var value = Int(order[index]) - Int(s[index]) - borrow
            if value < 0 { value += 256; borrow = 1 } else { borrow = 0 }
            other[index] = UInt8(value)
        }
        let (low, high) = s.lexicographicallyPrecedes(other) ? (s, other) : (other, s)
        func encode(_ half: [UInt8]) throws -> Data {
            try P256.Signing.ECDSASignature(rawRepresentation: raw.prefix(32) + Data(half)).derRepresentation
        }
        return (try encode(low), try encode(high))
    }

    private static func append(_ field: Data, to data: inout Data) {
        append(UInt32(field.count), to: &data)
        data.append(field)
    }

    private static func append<T: FixedWidthInteger>(_ value: T, to data: inout Data) {
        withUnsafeBytes(of: value.bigEndian) { data.append(contentsOf: $0) }
    }
}

private extension Data {
    init(hexString: String) {
        var bytes = [UInt8]()
        var index = hexString.startIndex
        while index < hexString.endIndex {
            let next = hexString.index(index, offsetBy: 2)
            bytes.append(UInt8(hexString[index..<next], radix: 16)!)
            index = next
        }
        self.init(bytes)
    }
}
