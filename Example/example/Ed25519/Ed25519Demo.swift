//
//  Ed25519Demo.swift
//  example
//
//  Runs both parties of the Ed25519 login with CryptoVault. The library has
//  one signer and one verifier and does not know who is the client and who is
//  the server. Those roles, and everything that follows from them, are in
//  Ed25519Contract.swift. Each important step goes to the log.
//

import CryptoKit
import CryptoVault
import Foundation

// MARK: - The server role (a variable in this example)

/// Enrolls public keys, issues single-use challenges and verifies login
/// payloads. It looks the key up by key ID, rebuilds the signed message from
/// its own state and consumes the challenge before it verifies.
final class Ed25519Server {
    struct Challenge {
        let value: Data
        let keyID: UInt32?
        let expiresAt: Date
    }

    private struct Pending {
        let identifier: Data
        let label: String
        let keyID: UInt32?
        let expiresAt: Date
    }

    private var pending: [Data: Pending] = [:]
    private var keys: [UInt32: Data] = [:]
    private var nextKeyID: UInt32 = 1
    private let log: DemoLog

    init(log: DemoLog) {
        self.log = log
    }

    /// For enrollment the server assigns the key ID, so the proof of
    /// possession covers it.
    func issueChallenge(identifier: Data, label: String, assignKeyID: Bool, now: Date = Date()) -> Challenge {
        let value = Data((0..<16).map { _ in UInt8.random(in: .min ... .max) })
        let keyID: UInt32? = assignKeyID ? nextKeyID : nil
        let expiresAt = now.addingTimeInterval(Ed25519Contract.challengeLifetime)
        pending[value] = Pending(identifier: identifier, label: label, keyID: keyID, expiresAt: expiresAt)
        log.add("server: challenge \(value.hex) for \"\(label)\", single use, \(Int(Ed25519Contract.challengeLifetime)) seconds" +
                (keyID.map { ", key ID \($0)" } ?? ""))
        return Challenge(value: value, keyID: keyID, expiresAt: expiresAt)
    }

    /// Applies the key policy, then checks the proof of possession: the key
    /// signed the server's challenge.
    func enroll(
        publicKey: Data, protection: KeyProtection, identifier: Data, challenge: Data,
        timestamp: Date, proof: Data, now: Date = Date()
    ) throws {
        log.add("server: enrollment request, key level \(protection) (the client's claim)")
        guard Ed25519Contract.acceptedProtections.contains(protection) else {
            log.add("server: refused, policy does not accept \(protection) keys")
            throw CryptoVaultError.verificationFailed
        }
        let keyID = try check(
            label: Ed25519Contract.enrollLabel, payload: proof, identifier: identifier,
            challenge: challenge, timestamp: timestamp, candidate: publicKey, now: now
        )
        keys[keyID] = publicKey
        nextKeyID = keyID + 1
        log.add("server: key \(keyID) enrolled, proof of possession accepted")
    }

    /// Returns the key ID that signed.
    @discardableResult
    func login(
        payload: Data, identifier: Data, challenge: Data, timestamp: Date, now: Date = Date()
    ) throws -> UInt32 {
        try check(
            label: Ed25519Contract.loginLabel, payload: payload, identifier: identifier,
            challenge: challenge, timestamp: timestamp, candidate: nil, now: now
        )
    }

    private func check(
        label: String, payload: Data, identifier: Data, challenge: Data,
        timestamp: Date, candidate: Data?, now: Date
    ) throws -> UInt32 {
        // Consume first, even when a later check fails, so one challenge
        // answers once.
        guard let entry = pending.removeValue(forKey: challenge),
              entry.identifier == identifier,
              entry.label == label,
              entry.expiresAt > now,
              abs(timestamp.timeIntervalSince(now)) <= Ed25519Contract.freshnessWindow,
              let parsed = Ed25519Contract.parse(payload),
              entry.keyID == nil || entry.keyID == parsed.keyID,
              let publicKey = candidate ?? keys[parsed.keyID]
        else {
            log.add("server: refused before verifying (challenge, label, freshness, payload or key lookup). The reply says nothing about which")
            throw CryptoVaultError.verificationFailed
        }
        log.add("server: challenge consumed. Key ID \(parsed.keyID) from the payload, public key from the server's registry")

        // Built from this server's own state and the parsed key ID, never
        // from fields the client chose.
        let message = Ed25519Contract.message(
            label: label, keyID: parsed.keyID, identifier: identifier, challenge: challenge, timestamp: timestamp
        )
        log.add("server: rebuilt message \(message.count) bytes, fingerprint \(fingerprint(message))")
        try Ed25519Verifier.verify(parsed.signature, for: message, publicKey: publicKey)
        log.add("server: signature accepted")
        return parsed.keyID
    }
}

// MARK: - The client role (the app)

enum Ed25519Demo {
    private enum DemoError: Error {
        case missingKey
    }

    /// The mobile client. The flow only needs its public key, its protection
    /// level and a way to sign, so a software key and an enclave-wrapped key
    /// fit the same flow.
    private struct Client {
        let publicKey: Data
        let protection: KeyProtection
        let sign: (Data) throws -> Data
    }

    private struct Signed {
        let payload: Data
        let signature: Data
        let message: Data
        let timestamp: Date
    }

    // MARK: Software

    /// Both keys are variables: CryptoKit keys in memory, never stored.
    static func software() throws -> String {
        let key = Curve25519.Signing.PrivateKey()
        let client = Client(
            publicKey: key.publicKey.rawRepresentation,
            protection: .software,
            sign: { try key.signature(for: $0) }
        )
        return try run(client: client, mode: "software key in memory")
    }

    // MARK: Secure Enclave

    /// The Secure Enclave cannot hold an Ed25519 key, so the library wraps the
    /// seed with an enclave P-256 key and keeps only the wrapped bytes in the
    /// Keychain. The server key stays a variable.
    static func secureEnclave() throws -> String {
        let signer = try Ed25519Signer(configuration: Ed25519Configuration(
            service: Ed25519Contract.loginService,
            maximumMessageByteCount: Ed25519Contract.loginMaximumMessageByteCount
        ))
        let info = try signer.keyInfo() ?? signer.generateKey()
        let client = Client(publicKey: info.publicKey, protection: info.protection, sign: { try signer.sign($0) })
        return try run(client: client, mode: "seed wrapped by the Secure Enclave (\(info.protection))")
    }

    // MARK: The flow

    /// Builds the message from the app's own state and signs it.
    private static func sign(
        label: String, keyID: UInt32, identifier: Data, challenge: Data,
        with client: Client, log: DemoLog, timestamp: Date = Date()
    ) throws -> Signed {
        let message = Ed25519Contract.message(
            label: label, keyID: keyID, identifier: identifier, challenge: challenge, timestamp: timestamp
        )
        log.add("client: message \(message.count) bytes for \"\(label)\", fingerprint \(fingerprint(message))")
        let signature = try client.sign(message)
        log.add("client: signed, \(signature.count) bytes")
        return Signed(
            payload: Ed25519Contract.payload(keyID: keyID, signature: signature),
            signature: signature, message: message, timestamp: timestamp
        )
    }

    private static func run(client: Client, mode: String) throws -> String {
        let log = DemoLog("Ed25519")
        let server = Ed25519Server(log: log)
        let identifier = Ed25519Contract.demoIdentifier

        log.add("library fixes: Ed25519, the message signed as given, no nonce from the caller")
        log.add("client: \(mode), public key \(client.publicKey.count) bytes: \(client.publicKey.base64EncodedString())")

        // 1. Enroll: the client proves it holds the key.
        let enrollChallenge = server.issueChallenge(identifier: identifier, label: Ed25519Contract.enrollLabel, assignKeyID: true)
        guard let keyID = enrollChallenge.keyID else { throw DemoError.missingKey }
        let proof = try sign(
            label: Ed25519Contract.enrollLabel, keyID: keyID, identifier: identifier,
            challenge: enrollChallenge.value, with: client, log: log
        )
        try server.enroll(
            publicKey: client.publicKey, protection: client.protection, identifier: identifier,
            challenge: enrollChallenge.value, timestamp: proof.timestamp, proof: proof.payload
        )

        // 2. Login: the client signs a fresh challenge, the server verifies.
        let challenge = server.issueChallenge(identifier: identifier, label: Ed25519Contract.loginLabel, assignKeyID: false)
        let login = try sign(
            label: Ed25519Contract.loginLabel, keyID: keyID, identifier: identifier,
            challenge: challenge.value, with: client, log: log
        )
        log.add("client: payload \(login.payload.count) bytes = version 1 + key ID 4 + signature \(login.signature.count)")
        try server.login(
            payload: login.payload, identifier: identifier, challenge: challenge.value, timestamp: login.timestamp
        )
        log.add("both sides built the same message when the two fingerprints above match")

        // 3. Role swap: the server signs with its own variable key, the client verifies.
        let serverKey = Curve25519.Signing.PrivateKey()
        let reply = Ed25519Contract.message(
            label: Ed25519Contract.replyLabel, keyID: 0, identifier: identifier,
            challenge: challenge.value, timestamp: Date()
        )
        let replySignature = try serverKey.signature(for: reply)
        log.add("server: signed a reply, \(replySignature.count) bytes, key in memory")
        try Ed25519Verifier.verify(replySignature, for: reply, publicKey: serverKey.publicKey.rawRepresentation)
        log.add("client: reply verified with the server public key. Either party can sign and verify")

        return ([log.text, "", "App contract (not in the library):"] + Ed25519Contract.decisions).joined(separator: "\n")
    }
}
