//
//  Ed25519Contract.swift
//  example
//
//  This file is the example app's own contract with its (imaginary) server
//  for Ed25519 signing.
//  CryptoVault does not know any of it: the library only signs and seals the
//  bytes it is given. Your app defines its own labels, IDs and layouts, and
//  both sides of your protocol must build them byte for byte the same way.
//
//  The library owns the flow: key size, strict checks, key storage.
//  This app owns everything else, so another app can choose differently.
//
//  Ed25519Demo.swift runs the flow with the library.
//

import CryptoKit
import CryptoVault
import Foundation

// MARK: - Decisions this app made

/// The values this app picked. Another app can pick others: the library takes
/// each of them as a parameter and does not care which.
enum Ed25519Contract {
    /// Names the login key in the Keychain. One service, one key. The library
    /// has no key ID, so a rotation would use a new service name.
    static let loginService = "com.example.login-key"

    /// The key ID that goes into the signed message and the payload. Four
    /// bytes is this app's choice. The recipient looks the public key up by it.
    static let loginKeyID: UInt32 = 1

    /// The largest message this app signs. The library enforces it.
    static let loginMaximumMessageByteCount = 4_096

    /// How far the timestamp in a signed message may be from the server clock.
    /// The server enforces it, the library knows nothing about it.
    static let loginFreshnessWindow: TimeInterval = 120

    /// The identifier and the challenge a real app takes from its server.
    static let demoIdentifier = Data("user-42".utf8)
    static let demoChallenge = Data("challenge-from-server".utf8)
}

// MARK: - Signed message (for Ed25519Signer)

/// The bytes the example app signs for its "login" flow.
///
///     | len(label) (4) | label | keyID (4)
///     | len(identifier) (4) | identifier | len(challenge) (4) | challenge
///     | timestamp (8) |
///
/// Integers are big-endian and every variable field is length-prefixed, so two
/// different messages can never produce the same bytes. The label is the app's
/// own and differs per flow.
enum LoginSignedMessage {
    static let label = "example/v1/login"

    static func build(keyID: UInt32, identifier: Data, challenge: Data, timestamp: Date) -> Data {
        SignedMessage.build(
            label: label, keyID: keyID, identifier: identifier, challenge: challenge, timestamp: timestamp
        )
    }

    /// What the app sends: `| version (1) | keyID (4) | signature (64) |`.
    static func payload(keyID: UInt32, signature: Data) -> Data {
        var data = Data([0x01])
        append(keyID, to: &data)
        data.append(signature)
        return data
    }

    private static func append<T: FixedWidthInteger>(_ value: T, to data: inout Data) {
        withUnsafeBytes(of: value.bigEndian) { data.append(contentsOf: $0) }
    }
}
