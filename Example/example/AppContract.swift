//
//  AppContract.swift
//  example
//
//  This file is the example app's own contract with its (imaginary) server.
//  CryptoVault does not know any of it: the library only signs and seals the
//  bytes it is given. Your app defines its own labels, IDs and layouts, and
//  both sides of your protocol must build them byte for byte the same way.
//
//  The library owns the flow: key size, nonce, strict checks, key storage.
//  This app owns everything else, so another app can choose differently.
//

import CryptoKit
import CryptoVault
import Foundation

// MARK: - Decisions this app made

/// The values this app picked. Another app can pick others: the library takes
/// each of them as a parameter and does not care which.
enum AppContract {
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

    /// The label of the AES demo flow.
    static let demoAESLabel = "example/v1/aes-demo"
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
        var data = Data()
        append(Data(label.utf8), to: &data)
        append(keyID, to: &data)
        append(identifier, to: &data)
        append(challenge, to: &data)
        append(UInt64(max(0, timestamp.timeIntervalSince1970)), to: &data)
        return data
    }

    /// What the app sends: `| version (1) | keyID (4) | signature (64) |`.
    static func payload(keyID: UInt32, signature: Data) -> Data {
        var data = Data([0x01])
        append(keyID, to: &data)
        data.append(signature)
        return data
    }

    private static func append(_ field: Data, to data: inout Data) {
        append(UInt32(field.count), to: &data)
        data.append(field)
    }

    private static func append<T: FixedWidthInteger>(_ value: T, to data: inout Data) {
        withUnsafeBytes(of: value.bigEndian) { data.append(contentsOf: $0) }
    }
}

// MARK: - Encrypted payload (for AESGCMCipher)

/// The example app's envelope around `AESGCMCipher`:
///
///     | version (1) | keyID (4) | nonce (12) | ciphertext (n) | tag (16) |
///
/// The authenticated data is `version | keyID | len(label) (2) | label | context`,
/// so a payload cannot be opened under another label, context or key ID.
struct DemoEnvelope {
    static let version: UInt8 = 0x01
    private static let headerByteCount = 1 + 4

    let label: String

    func seal(_ plaintext: Data, using key: SymmetricKey, keyID: UInt32, context: Data) throws -> Data {
        let sealed = try AESGCMCipher.encrypt(
            plaintext, using: key, authenticating: aad(keyID: keyID, context: context)
        )
        var payload = Data([Self.version])
        withUnsafeBytes(of: keyID.bigEndian) { payload.append(contentsOf: $0) }
        payload.append(sealed)
        return payload
    }

    func open(_ payload: Data, using key: SymmetricKey, expectedKeyID: UInt32, context: Data) throws -> Data {
        let payload = Data(payload)
        guard payload.count >= Self.headerByteCount + AESGCMCipher.minimumSealedByteCount,
              payload[0] == Self.version,
              payload[1..<5].reduce(UInt32(0), { ($0 << 8) | UInt32($1) }) == expectedKeyID
        else {
            throw CryptoVaultError.decryptionFailed
        }
        return try AESGCMCipher.decrypt(
            payload.dropFirst(Self.headerByteCount),
            using: key,
            authenticating: aad(keyID: expectedKeyID, context: context)
        )
    }

    private func aad(keyID: UInt32, context: Data) -> Data {
        let label = Data(self.label.utf8)
        var aad = Data([Self.version])
        withUnsafeBytes(of: keyID.bigEndian) { aad.append(contentsOf: $0) }
        withUnsafeBytes(of: UInt16(label.count).bigEndian) { aad.append(contentsOf: $0) }
        aad.append(label)
        aad.append(context)
        return aad
    }
}
