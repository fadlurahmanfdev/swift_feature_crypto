//
//  ECDHContract.swift
//  example
//
//  This file is the example app's own contract for the X25519 exchange.
//  CryptoVault does not know any of it. The library agrees on a secret and
//  derives keys from the salt and info bytes it is given. This app decides
//  what those bytes hold, what the payload looks like, how long a challenge
//  lives, and how many messages a key may seal.
//
//  ECDHDemo.swift runs both parties of the exchange with the library, once
//  with X25519 keys in memory and once with a Secure Enclave P-256 key on the
//  client.
//

import CryptoVault
import Foundation

// MARK: - Decisions this app made

enum ECDHContract {
    /// The suites of this app. The version names the suite, and neither side
    /// reads the suite from the message.
    enum Suite {
        /// X25519 keys in memory on both sides, version 1.
        case x25519
        /// A P-256 key in the client's Secure Enclave and a one-time P-256 key
        /// on the server, version 2.
        case p256

        var version: UInt8 {
            switch self {
            case .x25519: return 0x01
            case .p256: return 0x02
            }
        }

        var publicKeyByteCount: Int {
            switch self {
            case .x25519: return X25519KeyPair.publicKeyByteCount
            case .p256: return P256KeyPair.publicKeyByteCount
            }
        }
    }

    /// Names the client key in the Keychain for the P-256 suite. One service,
    /// one key.
    static let clientService = "com.example.ecdh-p256-client"

    /// Whether this app refuses a device without a Secure Enclave. The example
    /// runs in the Simulator, so it accepts the software fallback and logs the
    /// protection level.
    static let requireHardware = false

    /// The version of the first suite, used by the X25519 flow.
    static let version = Suite.x25519.version

    /// The label of this flow. Another flow gets another label.
    static let label = "example/v1/ecdh-demo"

    /// The HKDF salt: fixed, not secret, and the same on both sides.
    static let salt = Data(label.utf8)

    /// One purpose per derived key. A key never does two jobs.
    static let senderToRecipient = "encrypt sender-to-recipient"
    static let recipientToSender = "encrypt recipient-to-sender"

    /// How long the recipient accepts an answer to its challenge.
    static let challengeLifetime: TimeInterval = 120

    /// How many messages one derived key may seal before a new exchange.
    /// The library cannot count, so the app does.
    static let maximumMessagesPerKey = 1_000

    static let demoIdentifier = Data("user-42".utf8)

    /// What the P-256 flow adds, as lines for the result sheet.
    static var p256Decisions: [String] {
        [
            "Suite: P-256, HKDF-SHA256, AES-256-GCM, version \(Suite.p256.version)",
            "Client key: P-256, made in the Secure Enclave, kept as an opaque blob in the Keychain, this device only. The public key (65 bytes, SEC 1 uncompressed) reaches the server from an authenticated source",
            "Server key: a one-time P-256 pair per message, in memory, dropped after one agreement",
            "Direction: the server seals first, so the server is the sender and the client the recipient. Another app can swap them",
            "Payload: version, sender public key (65 bytes), sealed bytes",
            "Not covered: key agreement authenticates nobody. The server must get the client public key over an authenticated channel, and a real app also signs the transcript.",
        ]
    }

    /// The decisions above, as lines for the result sheet. Built from the same
    /// constants, so the sheet cannot drift from the code.
    static var decisions: [String] {
        [
            "Suite: X25519, HKDF-SHA256, AES-256-GCM, version \(version)",
            "Label and salt: \(label)",
            "info: label, sender key, recipient key, identifier, challenge, purpose, each length-prefixed",
            "Purposes: \(senderToRecipient); \(recipientToSender)",
            "Payload: version, sender public key, sealed bytes",
            "Challenge: single use, \(Int(challengeLifetime)) seconds, bound to the identifier",
            "Limit: \(maximumMessagesPerKey) messages per derived key, then a new exchange",
            "Not covered: key agreement authenticates nobody. A real app also signs the transcript, as the Ed25519 login feature does.",
        ]
    }

    /// The bytes fed to HKDF as `info`:
    ///
    ///     | len(label) (4) | label | len(sender key) (4) | sender key
    ///     | len(recipient key) (4) | recipient key
    ///     | len(identifier) (4) | identifier | len(challenge) (4) | challenge
    ///     | len(purpose) (4) | purpose |
    ///
    /// Public keys are in role order (sender, then recipient) and in raw
    /// 32-byte form. Both sides build it from their own state.
    static func info(
        senderPublicKey: Data,
        recipientPublicKey: Data,
        identifier: Data,
        challenge: Data,
        purpose: String
    ) -> Data {
        var data = Data()
        for field in [Data(label.utf8), senderPublicKey, recipientPublicKey, identifier, challenge, Data(purpose.utf8)] {
            append(field, to: &data)
        }
        return data
    }

    /// The authenticated data for the AES layer, so a payload cannot be moved
    /// to another identifier, challenge or direction:
    ///
    ///     | version (1) | len(label) (4) | label | len(identifier) (4) | identifier
    ///     | len(challenge) (4) | challenge | len(direction) (4) | direction |
    static func aad(identifier: Data, challenge: Data, direction: String, suite: Suite = .x25519) -> Data {
        var data = Data([suite.version])
        for field in [Data(label.utf8), identifier, challenge, Data(direction.utf8)] {
            append(field, to: &data)
        }
        return data
    }

    /// What the sender transmits: `| version (1) | sender public key (32) | sealed |`.
    /// The sealed bytes are the library's output, nested unchanged.
    static func payload(senderPublicKey: Data, sealed: Data, suite: Suite = .x25519) -> Data {
        Data([suite.version]) + senderPublicKey + sealed
    }

    static func parse(_ payload: Data, suite: Suite = .x25519) -> (senderPublicKey: Data, sealed: Data)? {
        let payload = Data(payload)
        let keyEnd = 1 + suite.publicKeyByteCount
        guard payload.count >= keyEnd + AESGCMCipher.minimumSealedByteCount,
              payload[0] == suite.version
        else {
            return nil
        }
        return (payload[1..<keyEnd], payload[keyEnd...])
    }

    private static func append(_ field: Data, to data: inout Data) {
        withUnsafeBytes(of: UInt32(field.count).bigEndian) { data.append(contentsOf: $0) }
        data.append(field)
    }
}
