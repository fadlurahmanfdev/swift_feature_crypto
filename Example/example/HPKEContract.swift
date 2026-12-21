//
//  HPKEContract.swift
//  example
//
//  This file is the example app's own contract for the HPKE flow.
//  CryptoVault does not know any of it. The library seals to a public key and
//  opens with a key pair, using the info and aad bytes it is given. This app
//  decides what those bytes hold, what the payload looks like, how long a
//  challenge lives, and what happens after a message opens.
//
//  HPKEDemo.swift runs both parties of the exchange with the library.
//

import CryptoVault
import Foundation

// MARK: - Decisions this app made

@available(iOS 17.0, macOS 14.0, *)
enum HPKEContract {
    /// Payload version. It names the suite and the layouts below. Neither side
    /// reads the suite from the message.
    static let version: UInt8 = 0x01

    /// The label of this flow. Another flow gets another label, so a message
    /// sealed for one flow cannot be opened as another.
    static let label = "example/v1/hpke-demo"

    /// The name of the flow, the last field of `info`.
    static let flow = "submit-secret"

    /// How long the recipient accepts an answer to its challenge.
    static let challengeLifetime: TimeInterval = 120

    static let demoIdentifier = Data("user-42".utf8)

    /// The secret the demo server expects. A real app compares a hash.
    static let demoSecret = Data("P4ssw0rd".utf8)

    /// The decisions above, as lines for the result sheet. Built from the same
    /// constants, so the sheet cannot drift from the code.
    static var decisions: [String] {
        [
            "Suite: base mode, X25519, HKDF-SHA256, AES-256-GCM, version \(version). The library fixes it.",
            "Label: \(label), flow: \(flow)",
            "info: label, identifier, flow, each length-prefixed (fixed for the flow)",
            "aad: version, challenge, identifier, each length-prefixed (varies per message)",
            "Payload: version, sealed bytes (enc, ciphertext, tag), nested unchanged",
            "Challenge: single use, \(Int(challengeLifetime)) seconds, bound to the identifier, consumed before opening",
            "Key pair: one per challenge, opens once, released after use",
            "Not covered: base mode authenticates nobody, and the message length is visible. A real app signs the request, as the Ed25519 login feature does, and pads when length is sensitive.",
        ]
    }

    /// The bytes passed to HPKE as `info`:
    ///
    ///     | len(label) (4) | label | len(identifier) (4) | identifier
    ///     | len(flow) (4) | flow |
    ///
    /// Both sides build it from their own state.
    static func info(identifier: Data) -> Data {
        var data = Data()
        for field in [Data(label.utf8), identifier, Data(flow.utf8)] {
            append(field, to: &data)
        }
        return data
    }

    /// The bytes passed to HPKE as `aad`, so a payload cannot be moved to
    /// another challenge or identifier:
    ///
    ///     | version (1) | len(challenge) (4) | challenge
    ///     | len(identifier) (4) | identifier |
    static func aad(challenge: Data, identifier: Data) -> Data {
        var data = Data([version])
        for field in [challenge, identifier] {
            append(field, to: &data)
        }
        return data
    }

    /// What the sender transmits: `| version (1) | sealed |`. The sealed bytes
    /// are the library's output, nested unchanged.
    static func payload(sealed: Data) -> Data {
        Data([version]) + sealed
    }

    /// Checks the length and the version before the library is called.
    static func parse(_ payload: Data) -> Data? {
        let payload = Data(payload)
        guard payload.count >= 1 + HPKECipher.minimumSealedByteCount,
              payload[0] == version
        else {
            return nil
        }
        return payload.dropFirst()
    }

    private static func append(_ field: Data, to data: inout Data) {
        withUnsafeBytes(of: UInt32(field.count).bigEndian) { data.append(contentsOf: $0) }
        data.append(field)
    }
}
