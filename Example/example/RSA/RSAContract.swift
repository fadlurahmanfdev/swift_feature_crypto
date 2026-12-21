//
//  RSAContract.swift
//  example
//
//  This file is the example app's own contract for RSA. CryptoVault does not
//  know any of it. The library fixes the suite (OAEP and PSS with SHA-256),
//  checks every public key, wraps a 256-bit key and signs the bytes it is
//  given. This app decides the key encoding, the size policy, the envelope
//  around the wrapped key, the bytes bound into the AES step, what the signed
//  bytes hold, how long a challenge lives, and which keys it accepts.
//
//  RSADemo.swift runs both parties with the library.
//

import CryptoKit
import CryptoVault
import Foundation

// MARK: - Decisions this app made

enum RSAContract {
    /// Envelope and payload version. Neither side reads the suite from the
    /// message.
    static let version: UInt8 = 0x01

        /// Only the mobile client keeps its keys in the Keychain. The server keys
    /// are variables.
    static let deviceService = "com.example.rsa-device"

    /// The size of the in-memory keys of the software flows. Smaller than the
    /// goal of 3072 so that the demo does not wait, and above the 2048 minimum
    /// this app accepts from a peer.
    static let softwareModulusBitCount = 2048

    /// The key IDs this app gives its parties. Four bytes is this app's choice.
    static let serverKeyID: UInt32 = 1
    static let deviceKeyID: UInt32 = 2

    /// Every party uses this one encoding for public keys.
    static let publicKeyEncoding = RSAPublicKeyEncoding.subjectPublicKeyInfo

    /// 3072 bits first. This app accepts a 2048-bit key when the device cannot
    /// make a larger one, and logs the size it got. A high-value flow could use
    /// `.require3072`.
    static let modulus = RSAModulusPolicy.allow2048Fallback

    /// The example runs in the Simulator, so it accepts a software wrapping key.
    static let requireHardware = false

    /// `.none` keeps the demo free of prompts. A real app that guards a
    /// high-value key would use `.userPresence`, which needs a Secure Enclave.
    static let userAuthentication = UserAuthentication.none

    static let maximumMessageByteCount = 4_096

    /// How long a party accepts an answer to its challenge, and how far the
    /// timestamp in a signed message may be from its clock.
    static let challengeLifetime: TimeInterval = 120
    static let freshnessWindow: TimeInterval = 120

    /// The smallest modulus this app accepts from a peer, and the protection
    /// levels it accepts. Both are the peer's claim, not proof.
    static let minimumPeerModulusBitCount = 2048
    static let acceptedProtections: [KeyProtection] = [.hardwareWrapped, .software]

    /// One label per flow, so a payload or a signature made for one flow never
    /// works in another.
    static let wrapLabel = "example/v1/rsa-wrap"
    static let wrapReplyLabel = "example/v1/rsa-wrap-reply"
    static let enrollLabel = "example/v1/rsa-enroll"
    static let loginLabel = "example/v1/rsa-login"
    static let replyLabel = "example/v1/rsa-reply"

    static let demoIdentifier = Data("user-42".utf8)

    static func configuration(service: String) -> RSAKeyConfiguration {
        RSAKeyConfiguration(
            service: service,
            requireHardware: requireHardware,
            userAuthentication: userAuthentication,
            modulus: modulus,
            publicKeyEncoding: publicKeyEncoding
        )
    }

    static func makeSigner(service: String) throws -> RSASigner {
        try RSASigner(configuration: configuration(service: service), maximumMessageByteCount: maximumMessageByteCount)
    }

    static func makeUnwrappingKey(service: String) throws -> RSAUnwrappingKey {
        try RSAUnwrappingKey(configuration: configuration(service: service))
    }

    /// The decisions above, as lines for the result sheet. Built from the same
    /// constants, so the sheet cannot drift from the code.
    static var wrapDecisions: [String] {
        [
            "Public key: SubjectPublicKeyInfo (DER). Size policy: 3072 bits, 2048 allowed as a fallback",
            "Labels: \(wrapLabel); \(wrapReplyLabel)",
            "Envelope: version \(version), key ID (4 bytes), wrapped key (as long as the modulus), AES-GCM nonce, ciphertext, tag",
            "AES aad: version, key ID, label, identifier, challenge, each length-prefixed",
            "Challenge: single use, \(Int(challengeLifetime)) seconds, bound to the identifier",
            "Peer policy: modulus at least \(minimumPeerModulusBitCount) bits, \(acceptedProtections.map { "\($0)" }.joined(separator: " and ")) keys. The level is the peer's claim, not proof",
            "Not covered: how a public key is enrolled, rotation, revocation, attestation, throttling of repeated failures",
        ]
    }

    static var signDecisions: [String] {
        [
            "Public key: SubjectPublicKeyInfo (DER). Signature: as long as the modulus. Size policy: 3072 bits, 2048 allowed as a fallback",
            "Labels: \(enrollLabel); \(loginLabel); \(replyLabel)",
            "Signed message: label, key ID, identifier, challenge, timestamp, each length-prefixed (the layout of SignedMessage)",
            "Payload: version \(version), key ID (4 bytes), signature",
            "Challenge: single use, \(Int(challengeLifetime)) seconds, bound to the identifier and the label",
            "Freshness: timestamp within \(Int(freshnessWindow)) seconds of the registry clock",
            "Key policy: modulus at least \(minimumPeerModulusBitCount) bits, \(acceptedProtections.map { "\($0)" }.joined(separator: " and ")) keys. The level is the device's claim, not proof",
            "Size limit: \(maximumMessageByteCount) bytes per signed message",
            "Not covered: who may enroll, attestation, rotation and revocation of keys",
        ]
    }
}

// MARK: - Signed message and payload

extension RSAContract {
    /// The bytes that get signed. The layout is `SignedMessage`, with this
    /// contract's labels, so both sides build the same bytes.
    static func message(
        label: String, keyID: UInt32, identifier: Data, challenge: Data, timestamp: Date
    ) -> Data {
        SignedMessage.build(
            label: label, keyID: keyID, identifier: identifier, challenge: challenge, timestamp: timestamp
        )
    }

    /// What the device sends: `| version (1) | keyID (4) | signature (rest) |`.
    static func payload(keyID: UInt32, signature: Data) -> Data {
        var data = Data([version])
        data.append(keyID.bigEndianBytes)
        data.append(signature)
        return data
    }

    static func parse(_ payload: Data) -> (keyID: UInt32, signature: Data)? {
        let payload = Data(payload)
        guard payload.count > 5, payload[0] == version else { return nil }
        return (payload[1..<5].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }, Data(payload[5...]))
    }
}

// MARK: - Envelope around the wrapped key

/// The example app's envelope for a wrapped AES key and the data under it:
///
///     | version (1) | keyID (4) | wrapped key (modulus length) | nonce (12) | ciphertext (n) | tag (16) |
///
/// The library returns the wrapped key and the sealed bytes. The version, the
/// key ID and the order are this app's. OAEP takes no context, so the context
/// goes into the AES `aad`:
///
///     | version (1) | keyID (4) | len(label) (2) | label | len(identifier) (4) | identifier
///     | len(challenge) (4) | challenge |
///
/// A payload cannot be opened under another label, key ID, identifier or
/// challenge.
enum RSAEnvelope {
    static let headerByteCount = 1 + 4

    static func aad(label: String, keyID: UInt32, identifier: Data, challenge: Data) -> Data {
        let label = Data(label.utf8)
        var aad = Data([RSAContract.version])
        aad.append(keyID.bigEndianBytes)
        aad.append(UInt16(label.count).bigEndianBytes)
        aad.append(label)
        aad.append(UInt32(identifier.count).bigEndianBytes)
        aad.append(identifier)
        aad.append(UInt32(challenge.count).bigEndianBytes)
        aad.append(challenge)
        return aad
    }

    static func assemble(keyID: UInt32, wrapped: Data, sealed: Data) -> Data {
        var payload = Data([RSAContract.version])
        payload.append(keyID.bigEndianBytes)
        payload.append(wrapped)
        payload.append(sealed)
        return payload
    }

    /// The reader knows the length of the wrapped key from its own key. Returns
    /// `nil` for anything that is not an envelope this app wrote for `keyID`.
    static func parse(
        _ payload: Data, wrappedByteCount: Int, expectedKeyID: UInt32
    ) -> (wrapped: Data, sealed: Data)? {
        let payload = Data(payload)
        let sealedStart = headerByteCount + wrappedByteCount
        guard payload.count >= sealedStart + AESGCMCipher.minimumSealedByteCount,
              payload[0] == RSAContract.version,
              payload[1..<5].reduce(UInt32(0), { ($0 << 8) | UInt32($1) }) == expectedKeyID
        else {
            return nil
        }
        return (Data(payload[headerByteCount..<sealedStart]), Data(payload[sealedStart...]))
    }
}

extension FixedWidthInteger {
    /// Big-endian bytes, the byte order every layout of this app uses.
    var bigEndianBytes: Data {
        withUnsafeBytes(of: bigEndian) { Data($0) }
    }
}
