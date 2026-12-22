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
        let protection: CryptoVaultKeyProtection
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
        log.add("server: challenge for \"\(label)\": \(value.hex)" + (keyID.map { ", key ID \($0)" } ?? ""))
        return Challenge(value: value, keyID: keyID, expiresAt: expiresAt)
    }

    /// Applies the key policy, then checks the proof of possession: the key
    /// signed the registry's challenge.
    func enroll(
        publicKey: Data,
        protection: CryptoVaultKeyProtection,
        identifier: Data,
        challenge: Data,
        timestamp: Date,
        proof: Data,
        now: Date = Date()
    ) throws {
        guard ECDSAContract.acceptedProtections.contains(protection) else {
            throw CryptoVaultError.verificationFailed
        }
        let keyID = try check(
            label: ECDSAContract.enrollLabel, payload: proof, identifier: identifier,
            challenge: challenge, timestamp: timestamp, candidate: publicKey, now: now
        )
        keys[keyID] = EnrolledKey(publicKey: publicKey, protection: protection)
        nextKeyID = keyID + 1
        log.add("server: key \(keyID) enrolled")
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
            throw CryptoVaultError.verificationFailed
        }
        // Built from this registry's own state and the parsed key ID, never
        // from fields the device chose.
        let message = ECDSAContract.message(
            label: label, keyID: parsed.keyID, identifier: identifier, challenge: challenge, timestamp: timestamp
        )
        try CryptoVaultECDSA.verify(parsed.signature, for: message, publicKey: publicKey, format: ECDSAContract.format)
        log.add("server: \"\(label)\" verified")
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
        let protection: CryptoVaultKeyProtection
        let sign: (Data) throws -> Data
    }

    private struct Signed {
        let payload: Data
        let signature: Data
        let message: Data
        let timestamp: Date
    }

    static func makeSigner(service: String) throws -> CryptoVaultECDSA {
        try CryptoVaultECDSA(configuration: CryptoVaultECDSAConfiguration(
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
        let signature = try client.sign(message)
        log.addSigned("client", label: label, keyID: keyID, identifier: identifier, challenge: challenge, timestamp: timestamp, signature: signature)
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

    // MARK: Software

    /// Both keys are variables: CryptoKit keys in memory, never stored.
    static func software() throws -> String {
        let key = P256.Signing.PrivateKey()
        let client = Client(
            publicKey: key.publicKey.derRepresentation,
            protection: .software,
            sign: { try key.signature(for: $0).derRepresentation }
        )
        let log = DemoLog("ECDSA")
        log.add("client key: software, public key (base64): \(client.publicKey.base64EncodedString())")
        return try run(client: client, log: log)
    }

    // MARK: Secure Enclave

    /// The client key is made inside the Secure Enclave and never leaves it.
    /// The server key stays a variable.
    static func secureEnclave() throws -> String {
        let log = DemoLog("ECDSA")
        try log.requireSecureEnclave()
        let signer = try makeSigner(service: ECDSAContract.deviceService)
        let info = try signer.keyInfo() ?? signer.generateKey()
        let client = Client(publicKey: info.publicKey, protection: info.protection, sign: { try signer.sign($0) })
        log.add("client key: made inside the Secure Enclave (\(info.protection)), public key (base64): \(info.publicKey.base64EncodedString())")
        return try run(client: client, log: log)
    }

    // MARK: The flow

    private static func run(client: Client, log: DemoLog) throws -> String {
        let server = DemoRegistry(log: log)
        let identifier = ECDSAContract.demoIdentifier

        let keyID = try enroll(client, server: server, log: log)

        let challenge = server.issueChallenge(identifier: identifier, label: ECDSAContract.loginLabel, assignKeyID: false)
        let login = try sign(
            label: ECDSAContract.loginLabel, keyID: keyID, identifier: identifier,
            challenge: challenge.value, with: client, log: log
        )
        log.add("payload (base64): \(login.payload.base64EncodedString())")
        log.add("  version \(login.payload[0]), key ID \(keyID), signature \(login.signature.count) bytes (DER)")

        try server.login(
            payload: login.payload, identifier: identifier, challenge: challenge.value, timestamp: login.timestamp
        )

        // Role swap: the server signs with its own variable key, the client verifies.
        let serverKey = P256.Signing.PrivateKey()
        let replyTime = Date()
        let reply = ECDSAContract.message(
            label: ECDSAContract.replyLabel, keyID: 0, identifier: identifier,
            challenge: challenge.value, timestamp: replyTime
        )
        let replySignature = try serverKey.signature(for: reply).derRepresentation
        log.addSigned("server", label: ECDSAContract.replyLabel, keyID: 0, identifier: identifier, challenge: challenge.value, timestamp: replyTime, signature: replySignature)
        try CryptoVaultECDSA.verify(
            replySignature, for: reply, publicKey: serverKey.publicKey.derRepresentation, format: ECDSAContract.format
        )
        log.add("client: server reply verified")
        return log.text
    }
}
