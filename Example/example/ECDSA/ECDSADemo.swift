//
//  ECDSADemo.swift
//  example
//
//  Runs both parties of the signature exchange with CryptoVault. The library
//  has one signer and one verifier and does not know who is the device and who
//  is the registry. Those roles, and everything that follows from them, are in
//  ECDSAContract.swift. Each important step goes to the log.
//

import CryptoKit
import CryptoVault
import Foundation

// MARK: - The registry role (the server in a real app)

/// Enrolls public keys, issues single-use challenges and verifies login
/// payloads. It looks the key up by key ID, rebuilds the signed message from
/// its own state and consumes the challenge before it verifies.
final class DemoRegistry {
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

    private struct EnrolledKey {
        let publicKey: Data
        let protection: KeyProtection
    }

    private var pending: [Data: Pending] = [:]
    private var keys: [UInt32: EnrolledKey] = [:]
    private var nextKeyID: UInt32 = 1
    private let log: DemoLog

    init(log: DemoLog) {
        self.log = log
    }

    /// For enrollment the registry assigns the key ID, so the proof of
    /// possession covers it.
    func issueChallenge(identifier: Data, label: String, assignKeyID: Bool, now: Date = Date()) -> Challenge {
        let value = Data((0..<16).map { _ in UInt8.random(in: .min ... .max) })
        let keyID: UInt32? = assignKeyID ? nextKeyID : nil
        let expiresAt = now.addingTimeInterval(ECDSAContract.challengeLifetime)
        pending[value] = Pending(identifier: identifier, label: label, keyID: keyID, expiresAt: expiresAt)
        log.add("registry: challenge \(value.hex) for \"\(label)\", single use, \(Int(ECDSAContract.challengeLifetime)) seconds" +
                (keyID.map { ", key ID \($0)" } ?? ""))
        return Challenge(value: value, keyID: keyID, expiresAt: expiresAt)
    }

    /// Applies the key policy, then checks the proof of possession: the key
    /// signed the registry's challenge.
    func enroll(
        publicKey: Data,
        protection: KeyProtection,
        identifier: Data,
        challenge: Data,
        timestamp: Date,
        proof: Data,
        now: Date = Date()
    ) throws {
        log.add("registry: enrollment request, key level \(protection) (the device's claim)")
        guard ECDSAContract.acceptedProtections.contains(protection) else {
            log.add("registry: refused, policy does not accept \(protection) keys")
            throw CryptoVaultError.verificationFailed
        }
        let keyID = try check(
            label: ECDSAContract.enrollLabel, payload: proof, identifier: identifier,
            challenge: challenge, timestamp: timestamp, candidate: publicKey, now: now
        )
        keys[keyID] = EnrolledKey(publicKey: publicKey, protection: protection)
        nextKeyID = keyID + 1
        log.add("registry: key \(keyID) enrolled, proof of possession accepted")
    }

    /// Returns the key ID that signed.
    @discardableResult
    func login(
        payload: Data,
        identifier: Data,
        challenge: Data,
        timestamp: Date,
        now: Date = Date()
    ) throws -> UInt32 {
        try check(
            label: ECDSAContract.loginLabel, payload: payload, identifier: identifier,
            challenge: challenge, timestamp: timestamp, candidate: nil, now: now
        )
    }

    private func check(
        label: String,
        payload: Data,
        identifier: Data,
        challenge: Data,
        timestamp: Date,
        candidate: Data?,
        now: Date
    ) throws -> UInt32 {
        // Consume first, even when a later check fails, so one challenge
        // answers once.
        guard let entry = pending.removeValue(forKey: challenge),
              entry.identifier == identifier,
              entry.label == label,
              entry.expiresAt > now,
              abs(timestamp.timeIntervalSince(now)) <= ECDSAContract.freshnessWindow,
              let parsed = ECDSAContract.parse(payload),
              entry.keyID == nil || entry.keyID == parsed.keyID,
              let publicKey = candidate ?? keys[parsed.keyID]?.publicKey
        else {
            log.add("registry: refused before verifying (challenge, label, freshness, payload or key lookup). The reply says nothing about which")
            throw CryptoVaultError.verificationFailed
        }
        log.add("registry: challenge consumed. Key ID \(parsed.keyID) from the payload, public key from the registry")

        // Built from this registry's own state and the parsed key ID, never
        // from fields the device chose.
        let message = ECDSAContract.message(
            label: label, keyID: parsed.keyID, identifier: identifier, challenge: challenge, timestamp: timestamp
        )
        log.add("registry: rebuilt message \(message.count) bytes, fingerprint \(fingerprint(message))")
        try ECDSAVerifier.verify(parsed.signature, for: message, publicKey: publicKey, format: ECDSAContract.format)
        log.add("registry: signature accepted")
        return parsed.keyID
    }

    func publicKey(forKeyID keyID: UInt32) -> Data? {
        keys[keyID]?.publicKey
    }
}

// MARK: - The device role (the app)

enum ECDSADemo {
    private enum DemoError: Error {
        case missingKey
    }

    /// The mobile client. The flow only needs its public key, its protection
    /// level and a way to sign, so a software key and an enclave key fit the
    /// same flow.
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

    static func makeSigner(service: String) throws -> ECDSASigner {
        try ECDSASigner(configuration: ECDSAConfiguration(
            service: service,
            requireHardware: false,
            maximumMessageByteCount: ECDSAContract.maximumMessageByteCount,
            format: ECDSAContract.format
        ))
    }

    /// Builds the message from the app's own state and signs it.
    private static func sign(
        label: String,
        keyID: UInt32,
        identifier: Data,
        challenge: Data,
        with client: Client,
        log: DemoLog,
        timestamp: Date = Date()
    ) throws -> Signed {
        let message = ECDSAContract.message(
            label: label, keyID: keyID, identifier: identifier, challenge: challenge, timestamp: timestamp
        )
        log.add("client: message \(message.count) bytes for \"\(label)\", fingerprint \(fingerprint(message))")
        let signature = try client.sign(message)
        log.add("client: signed, \(signature.count) bytes DER, hashed once with SHA-256")
        return Signed(
            payload: ECDSAContract.payload(keyID: keyID, signature: signature),
            signature: signature, message: message, timestamp: timestamp
        )
    }

    /// Enrolls the client key with the server. Returns the key ID.
    private static func enroll(_ client: Client, server: DemoRegistry, log: DemoLog) throws -> UInt32 {
        let identifier = ECDSAContract.demoIdentifier
        let challenge = server.issueChallenge(identifier: identifier, label: ECDSAContract.enrollLabel, assignKeyID: true)
        guard let keyID = challenge.keyID else { throw DemoError.missingKey }
        let proof = try sign(
            label: ECDSAContract.enrollLabel, keyID: keyID, identifier: identifier,
            challenge: challenge.value, with: client, log: log
        )
        try server.enroll(
            publicKey: client.publicKey, protection: client.protection, identifier: identifier,
            challenge: challenge.value, timestamp: proof.timestamp, proof: proof.payload
        )
        return keyID
    }

    private static func describeContract(_ log: DemoLog) {
        log.add("library fixes: P-256, SHA-256, message hashed once, no nonce from the caller")
        log.add("app chose: public key SubjectPublicKeyInfo, signature DER, twin policy accept both")
    }

    // MARK: Software

    /// Both keys are variables: CryptoKit keys in memory, never stored.
    static func software() throws -> String {
        let key = P256.Signing.PrivateKey()
        let client = Client(
            publicKey: key.publicKey.derRepresentation,
            protection: .software,
            sign: { try key.signature(for: $0).derRepresentation }
        )
        return try run(client: client, mode: "software key in memory")
    }

    // MARK: Secure Enclave

    /// The client key is made inside the Secure Enclave and never leaves it.
    /// The server key stays a variable.
    static func secureEnclave() throws -> String {
        let signer = try makeSigner(service: ECDSAContract.deviceService)
        let info = try signer.keyInfo() ?? signer.generateKey()
        let client = Client(publicKey: info.publicKey, protection: info.protection, sign: { try signer.sign($0) })
        return try run(client: client, mode: "Secure Enclave key (\(info.protection))")
    }

    // MARK: The flow

    private static func run(client: Client, mode: String) throws -> String {
        let log = DemoLog("ECDSA")
        let server = DemoRegistry(log: log)
        let identifier = ECDSAContract.demoIdentifier

        describeContract(log)
        log.add("client: \(mode), protection \(client.protection), public key \(client.publicKey.count) bytes: \(client.publicKey.base64EncodedString())")

        let keyID = try enroll(client, server: server, log: log)

        let challenge = server.issueChallenge(identifier: identifier, label: ECDSAContract.loginLabel, assignKeyID: false)
        let login = try sign(
            label: ECDSAContract.loginLabel, keyID: keyID, identifier: identifier,
            challenge: challenge.value, with: client, log: log
        )
        log.add("client: payload \(login.payload.count) bytes = version 1 + key ID 4 + signature \(login.signature.count)")

        try server.login(
            payload: login.payload, identifier: identifier, challenge: challenge.value, timestamp: login.timestamp
        )
        log.add("both sides built the same message when the two fingerprints above match")

        // A signature is not an ID: signing again gives another valid one.
        let again = try client.sign(login.message)
        log.add("client: signed the same message again, signatures differ: \(again != login.signature)")
        for signature in [login.signature, again] {
            try ECDSAVerifier.verify(signature, for: login.message, publicKey: client.publicKey, format: ECDSAContract.format)
        }
        log.add("both signatures verify, so signature bytes must never be a message ID")

        // Role swap: the server signs with its own variable key, the client verifies.
        let serverKey = P256.Signing.PrivateKey()
        let reply = ECDSAContract.message(
            label: ECDSAContract.replyLabel, keyID: 0, identifier: identifier,
            challenge: challenge.value, timestamp: Date()
        )
        let replySignature = try serverKey.signature(for: reply).derRepresentation
        log.add("server: signed a reply, \(replySignature.count) bytes DER, key in memory")
        try ECDSAVerifier.verify(
            replySignature, for: reply, publicKey: serverKey.publicKey.derRepresentation, format: ECDSAContract.format
        )
        log.add("client: reply verified with the server public key. Either party can sign and verify")

        return ([log.text, "", "App contract (not in the library):"] + ECDSAContract.decisions).joined(separator: "\n")
    }
}
