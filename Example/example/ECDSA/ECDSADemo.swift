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
        case shouldHaveFailed
        case missingKey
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

    private static func keyInfo(_ signer: ECDSASigner, who: String, log: DemoLog) throws -> ECDSAKeyInfo {
        if let existing = try signer.keyInfo() {
            log.add("\(who): key reused")
            return existing
        }
        let created = try signer.generateKey()
        log.add("\(who): key created")
        return created
    }

    /// Builds the message from the app's own state and signs it.
    private static func sign(
        label: String,
        keyID: UInt32,
        identifier: Data,
        challenge: Data,
        with signer: ECDSASigner,
        who: String,
        log: DemoLog,
        timestamp: Date = Date()
    ) throws -> Signed {
        let message = ECDSAContract.message(
            label: label, keyID: keyID, identifier: identifier, challenge: challenge, timestamp: timestamp
        )
        log.add("\(who): message \(message.count) bytes for \"\(label)\", fingerprint \(fingerprint(message))")
        let signature = try signer.sign(message)
        log.add("\(who): signed, \(signature.count) bytes DER, hashed once with SHA-256, checked by the library before it returned")
        return Signed(
            payload: ECDSAContract.payload(keyID: keyID, signature: signature),
            signature: signature, message: message, timestamp: timestamp
        )
    }

    /// Enrolls the device key with the registry. Returns the key ID.
    private static func enroll(
        _ signer: ECDSASigner, info: ECDSAKeyInfo, registry: DemoRegistry, log: DemoLog
    ) throws -> UInt32 {
        let identifier = ECDSAContract.demoIdentifier
        let challenge = registry.issueChallenge(identifier: identifier, label: ECDSAContract.enrollLabel, assignKeyID: true)
        let keyID = try XCTUnwrapLike(challenge.keyID)
        let proof = try sign(
            label: ECDSAContract.enrollLabel, keyID: keyID, identifier: identifier,
            challenge: challenge.value, with: signer, who: "device", log: log
        )
        try registry.enroll(
            publicKey: info.publicKey, protection: info.protection, identifier: identifier,
            challenge: challenge.value, timestamp: proof.timestamp, proof: proof.payload
        )
        return keyID
    }

    private static func XCTUnwrapLike<T>(_ value: T?) throws -> T {
        guard let value else { throw DemoError.missingKey }
        return value
    }

    private static func describeContract(_ log: DemoLog) {
        log.add("library fixes: P-256, SHA-256, message hashed once, no nonce from the caller")
        log.add("app chose: public key SubjectPublicKeyInfo, signature DER, twin policy accept both")
    }

    // MARK: Sign and verify

    static func signAndVerify() throws -> String {
        let log = DemoLog("ECDSA")
        let registry = DemoRegistry(log: log)
        let device = try makeSigner(service: ECDSAContract.deviceService)
        let identifier = ECDSAContract.demoIdentifier

        describeContract(log)
        let info = try keyInfo(device, who: "device", log: log)
        log.add("device: protection \(info.protection), public key \(info.publicKey.count) bytes: \(info.publicKey.base64EncodedString())")

        let keyID = try enroll(device, info: info, registry: registry, log: log)

        let challenge = registry.issueChallenge(identifier: identifier, label: ECDSAContract.loginLabel, assignKeyID: false)
        let login = try sign(
            label: ECDSAContract.loginLabel, keyID: keyID, identifier: identifier,
            challenge: challenge.value, with: device, who: "device", log: log
        )
        log.add("device: payload \(login.payload.count) bytes = version 1 + key ID 4 + signature \(login.signature.count)")

        try registry.login(
            payload: login.payload, identifier: identifier, challenge: challenge.value, timestamp: login.timestamp
        )
        log.add("both sides built the same message when the two fingerprints above match")

        // A signature is not an ID: signing again gives another valid one.
        let again = try device.sign(login.message)
        log.add("device: signed the same message again, signatures differ: \(again != login.signature)")
        for signature in [login.signature, again] {
            try ECDSAVerifier.verify(signature, for: login.message, publicKey: info.publicKey, format: ECDSAContract.format)
        }
        log.add("both signatures verify, so signature bytes must never be a message ID")

        // Role swap: the registry signs, the device verifies.
        let registrySigner = try makeSigner(service: ECDSAContract.registryService)
        let registryInfo = try keyInfo(registrySigner, who: "registry", log: log)
        let reply = ECDSAContract.message(
            label: ECDSAContract.replyLabel, keyID: 0, identifier: identifier,
            challenge: challenge.value, timestamp: Date()
        )
        let replySignature = try registrySigner.sign(reply)
        log.add("registry: signed a reply, \(replySignature.count) bytes DER, protection \(registryInfo.protection)")
        try ECDSAVerifier.verify(replySignature, for: reply, publicKey: registryInfo.publicKey, format: ECDSAContract.format)
        log.add("device: reply verified with the registry public key. Either party can sign and verify")

        return ([log.text, "", "App contract (not in the library):"] + ECDSAContract.decisions).joined(separator: "\n")
    }

    // MARK: Rejected signatures

    static func rejectedSignatures() throws -> String {
        let log = DemoLog("ECDSA")
        let registry = DemoRegistry(log: log)
        let device = try makeSigner(service: ECDSAContract.deviceService)
        let identifier = ECDSAContract.demoIdentifier
        let format = ECDSAContract.format

        describeContract(log)
        let info = try keyInfo(device, who: "device", log: log)
        let keyID = try enroll(device, info: info, registry: registry, log: log)

        let message = ECDSAContract.message(
            label: ECDSAContract.loginLabel, keyID: keyID, identifier: identifier,
            challenge: Data("challenge".utf8), timestamp: Date()
        )
        let signature = try device.sign(message)

        func rejected(_ name: String, _ body: () throws -> Void) throws {
            do {
                try body()
                throw DemoError.shouldHaveFailed
            } catch let error as CryptoVaultError {
                log.add("\(name): rejected, \(error). The error does not say why")
            }
        }

        try ECDSAVerifier.verify(signature, for: message, publicKey: info.publicKey, format: format)
        log.add("control: the valid signature is accepted")

        try rejected("changed byte in the message") {
            var changed = message
            changed[changed.count - 1] ^= 0x01
            try ECDSAVerifier.verify(signature, for: changed, publicKey: info.publicKey, format: format)
        }
        try rejected("another key") {
            let other = try makeSigner(service: ECDSAContract.registryService)
            let otherInfo = try keyInfo(other, who: "registry", log: log)
            try ECDSAVerifier.verify(signature, for: message, publicKey: otherInfo.publicKey, format: format)
        }
        try rejected("signature one byte short") {
            try ECDSAVerifier.verify(signature.dropLast(), for: message, publicKey: info.publicKey, format: format)
        }
        try rejected("raw signature where the contract says DER") {
            let raw = try P256.Signing.ECDSASignature(derRepresentation: signature).rawRepresentation
            try ECDSAVerifier.verify(raw, for: message, publicKey: info.publicKey, format: format)
        }

        // The twin of a valid signature verifies too. The policy decides.
        let forms = try ECDSAContract.twinForms(ofDER: signature)
        for (name, form) in [("lower s", forms.low), ("twin, higher s", forms.high)] {
            for (policy, strict) in [("accept both", ECDSAContract.format), ("require lower s", ECDSAContract.strictFormat)] {
                do {
                    try ECDSAVerifier.verify(form, for: message, publicKey: info.publicKey, format: strict)
                    log.add("\(name) under \"\(policy)\": accepted")
                } catch {
                    log.add("\(name) under \"\(policy)\": rejected, \(error)")
                }
            }
        }

        // App-level rules on the registry.
        let wrongLabel = registry.issueChallenge(identifier: identifier, label: ECDSAContract.loginLabel, assignKeyID: false)
        let otherFlow = try sign(
            label: ECDSAContract.replyLabel, keyID: keyID, identifier: identifier,
            challenge: wrongLabel.value, with: device, who: "device", log: log
        )
        try rejected("message signed for another label") {
            try registry.login(
                payload: otherFlow.payload, identifier: identifier,
                challenge: wrongLabel.value, timestamp: otherFlow.timestamp
            )
        }

        let challenge = registry.issueChallenge(identifier: identifier, label: ECDSAContract.loginLabel, assignKeyID: false)
        let login = try sign(
            label: ECDSAContract.loginLabel, keyID: keyID, identifier: identifier,
            challenge: challenge.value, with: device, who: "device", log: log
        )
        try registry.login(payload: login.payload, identifier: identifier, challenge: challenge.value, timestamp: login.timestamp)
        try rejected("the same payload sent again (replayed challenge)") {
            try registry.login(payload: login.payload, identifier: identifier, challenge: challenge.value, timestamp: login.timestamp)
        }

        return ([log.text, "", "App contract (not in the library):"] + ECDSAContract.decisions).joined(separator: "\n")
    }
}
