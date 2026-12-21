//
//  RSADemo.swift
//  example
//
//  Runs both parties of the RSA exchange with CryptoVault: the client signs a
//  login and both parties wrap an AES key to each other. The library has one
//  unwrapping key, one signer, one wrapper and one verifier, and it does not
//  know who is the client and who is the server. Those roles, and everything
//  that follows from them, are in RSAContract.swift. Each important step goes
//  to the log.
//
//  Key generation takes a moment, so AlgorithmView runs these flows off the
//  main thread.
//

import CryptoKit
import CryptoVault
import Foundation

// MARK: - A party that holds an unwrapping key

/// One party of the key transport. It holds an RSA identity, issues
/// single-use challenges, and both wraps to a peer and unwraps from one. The
/// client and the server are two instances of this one type, because the
/// library has no roles.
final class RSAParty {
    let name: String
    let keyID: UInt32
    let facts: RSAKeyFacts

    private let identity: RSAIdentity
    private let log: DemoLog
    private var pending: [Data: (identifier: Data, expiresAt: Date)] = [:]

    init(name: String, identity: RSAIdentity, keyID: UInt32, log: DemoLog) {
        self.name = name
        self.keyID = keyID
        self.facts = identity.unwrapping
        self.identity = identity
        self.log = log
    }

    /// The receiving side picks the challenge, so the sender cannot choose a
    /// value it has already seen.
    func issueChallenge(identifier: Data, now: Date = Date()) -> Data {
        let value = Data((0..<16).map { _ in UInt8.random(in: .min ... .max) })
        pending[value] = (identifier, now.addingTimeInterval(RSAContract.challengeLifetime))
        log.add("\(name): challenge \(value.hex), single use, \(Int(RSAContract.challengeLifetime)) seconds")
        return value
    }

    /// Seals `plaintext` under a fresh AES key and wraps that key to `peer`.
    /// The envelope carries the peer's key ID, and the context is bound into
    /// the AES `aad`.
    func send(
        _ plaintext: Data, to peer: RSAKeyFacts, peerKeyID: UInt32,
        label: String, identifier: Data, challenge: Data
    ) throws -> Data {
        log.add("\(name): peer key is \(peer.modulusBitCount) bits, level \(peer.protection) (the peer's claim)")
        guard peer.modulusBitCount >= RSAContract.minimumPeerModulusBitCount,
              RSAContract.acceptedProtections.contains(peer.protection)
        else {
            log.add("\(name): refused, this app's policy does not accept that key")
            throw CryptoVaultError.wrappingFailed
        }

        let aesKey = AESGCMCipher.generateKey()
        log.add("\(name): AES key made, \(aesKey.bitCount) bits, fingerprint \(fingerprint(aesKey))")

        let aad = RSAEnvelope.aad(label: label, keyID: peerKeyID, identifier: identifier, challenge: challenge)
        log.add("\(name): aad \(aad.count) bytes for \"\(label)\", key ID \(peerKeyID), fingerprint \(fingerprint(aad))")

        let sealed = try AESGCMCipher.encrypt(plaintext, using: aesKey, authenticating: aad)
        log.add("\(name): data sealed, \(sealed.count) bytes = nonce 12 + ciphertext \(plaintext.count) + tag 16")

        let wrapped = try RSAKeyWrapper.wrap(aesKey, publicKey: peer.publicKey, encoding: RSAContract.publicKeyEncoding)
        log.add("\(name): AES key wrapped with OAEP, \(wrapped.count) bytes, as long as the modulus (\(peer.modulusBitCount / 8)), fingerprint \(fingerprint(wrapped))")

        let payload = RSAEnvelope.assemble(keyID: peerKeyID, wrapped: wrapped, sealed: sealed)
        log.add("\(name): envelope \(payload.count) bytes = header \(RSAEnvelope.headerByteCount) + wrapped \(wrapped.count) + sealed \(sealed.count)")
        return payload
    }

    /// Consumes the challenge, parses the envelope, unwraps the AES key and
    /// opens the data. Every refusal throws a library error that does not say
    /// why, and the log says what this app knows.
    func receive(
        _ payload: Data, label: String, identifier: Data, challenge: Data, now: Date = Date()
    ) throws -> Data {
        // Consume first, even when a later check fails, so one challenge
        // answers once.
        guard let entry = pending.removeValue(forKey: challenge),
              entry.identifier == identifier,
              entry.expiresAt > now
        else {
            log.add("\(name): refused before unwrapping (challenge unknown, used, expired or for another identifier). The reply says nothing about which")
            throw CryptoVaultError.decryptionFailed
        }
        log.add("\(name): challenge consumed")

        guard let parts = RSAEnvelope.parse(
            payload, wrappedByteCount: facts.modulusBitCount / 8, expectedKeyID: keyID
        ) else {
            log.add("\(name): refused, not this app's envelope for key ID \(keyID). The reply says nothing about which check failed")
            throw CryptoVaultError.decryptionFailed
        }
        log.add("\(name): envelope parsed, key ID \(keyID), wrapped \(parts.wrapped.count) bytes, sealed \(parts.sealed.count) bytes")

        let aesKey: SymmetricKey
        do {
            aesKey = try identity.unwrap(parts.wrapped)
        } catch {
            log.add("\(name): unwrap refused, \(error). A wrong length, bad padding, a wrong key and a changed byte look the same")
            throw error
        }
        log.add("\(name): AES key unwrapped, \(aesKey.bitCount) bits, fingerprint \(fingerprint(aesKey))")

        let aad = RSAEnvelope.aad(label: label, keyID: keyID, identifier: identifier, challenge: challenge)
        do {
            let plaintext = try AESGCMCipher.decrypt(parts.sealed, using: aesKey, authenticating: aad)
            log.add("\(name): tag verified, data opened, \(plaintext.count) bytes")
            return plaintext
        } catch {
            log.add("\(name): data refused, \(error). No plaintext was returned. A wrong label, identifier, challenge or tag looks the same")
            throw error
        }
    }
}

// MARK: - The registry role for signatures (the server)

/// Enrolls public keys, issues single-use challenges and verifies login
/// payloads. It looks the key up by key ID, rebuilds the signed message from
/// its own state and consumes the challenge before it verifies.
final class RSARegistry {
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
    private var keys: [UInt32: RSAKeyFacts] = [:]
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
        let expiresAt = now.addingTimeInterval(RSAContract.challengeLifetime)
        pending[value] = Pending(identifier: identifier, label: label, keyID: keyID, expiresAt: expiresAt)
        log.add("registry: challenge \(value.hex) for \"\(label)\", single use, \(Int(RSAContract.challengeLifetime)) seconds" +
                (keyID.map { ", key ID \($0)" } ?? ""))
        return Challenge(value: value, keyID: keyID, expiresAt: expiresAt)
    }

    /// Applies the key policy, then checks the proof of possession: the key
    /// signed the registry's challenge.
    func enroll(
        info: RSAKeyFacts, identifier: Data, challenge: Data, timestamp: Date, proof: Data, now: Date = Date()
    ) throws {
        log.add("registry: enrollment request, \(info.modulusBitCount) bits, level \(info.protection) (the client's claim)")
        guard info.modulusBitCount >= RSAContract.minimumPeerModulusBitCount,
              RSAContract.acceptedProtections.contains(info.protection)
        else {
            log.add("registry: refused, policy does not accept this key")
            throw CryptoVaultError.verificationFailed
        }
        let keyID = try check(
            label: RSAContract.enrollLabel, payload: proof, identifier: identifier,
            challenge: challenge, timestamp: timestamp, candidate: info.publicKey, now: now
        )
        keys[keyID] = info
        nextKeyID = keyID + 1
        log.add("registry: key \(keyID) enrolled, proof of possession accepted")
    }

    /// Returns the key ID that signed.
    @discardableResult
    func login(
        payload: Data, identifier: Data, challenge: Data, timestamp: Date, now: Date = Date()
    ) throws -> UInt32 {
        try check(
            label: RSAContract.loginLabel, payload: payload, identifier: identifier,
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
              abs(timestamp.timeIntervalSince(now)) <= RSAContract.freshnessWindow,
              let parsed = RSAContract.parse(payload),
              entry.keyID == nil || entry.keyID == parsed.keyID,
              let publicKey = candidate ?? keys[parsed.keyID]?.publicKey
        else {
            log.add("registry: refused before verifying (challenge, label, freshness, payload or key lookup). The reply says nothing about which")
            throw CryptoVaultError.verificationFailed
        }
        log.add("registry: challenge consumed. Key ID \(parsed.keyID) from the payload, public key from the registry")

        // Built from this registry's own state and the parsed key ID, never
        // from fields the device chose.
        let message = RSAContract.message(
            label: label, keyID: parsed.keyID, identifier: identifier, challenge: challenge, timestamp: timestamp
        )
        log.add("registry: rebuilt message \(message.count) bytes, fingerprint \(fingerprint(message))")
        try RSAVerifier.verify(
            parsed.signature, for: message, publicKey: publicKey, encoding: RSAContract.publicKeyEncoding
        )
        log.add("registry: signature accepted")
        return parsed.keyID
    }
}

// MARK: - The flows

enum RSADemo {
    private enum DemoError: Error {
        case missingKey
    }

    private struct Signed {
        let payload: Data
        let signature: Data
        let message: Data
        let timestamp: Date
    }

    // MARK: Software

    /// Every key is a variable: Security keys in memory, never stored.
    static func software() throws -> String {
        let log = DemoLog("RSA")
        let client = try softwareIdentity(name: "client", log: log)
        let server = try softwareIdentity(name: "server", log: log)
        return try run(client: client, server: server, clientMode: "keys in memory", log: log)
    }

    // MARK: Secure Enclave

    /// The Secure Enclave cannot hold RSA. The library wraps each client
    /// private key with an enclave P-256 key and keeps only the wrapped bytes
    /// in the Keychain. The server keys stay variables.
    static func secureEnclave() throws -> String {
        let log = DemoLog("RSA")
        let client = try enclaveIdentity(name: "client", service: RSAContract.deviceService, log: log)
        let server = try softwareIdentity(name: "server", log: log)
        return try run(client: client, server: server, clientMode: "keys wrapped by the Secure Enclave", log: log)
    }

    private static func softwareIdentity(name: String, log: DemoLog) throws -> RSAIdentity {
        let start = Date()
        let signing = try SoftwareRSAKey(bits: RSAContract.softwareModulusBitCount)
        let unwrapping = try SoftwareRSAKey(bits: RSAContract.softwareModulusBitCount)
        let seconds = String(format: "%.2f", Date().timeIntervalSince(start))
        log.add("\(name): signing key and unwrapping key made in memory in \(seconds) s, \(signing.facts.modulusBitCount) bits, protection \(signing.facts.protection)")
        return RSAIdentity(
            signing: signing.facts, unwrapping: unwrapping.facts,
            sign: { try signing.sign($0) }, unwrap: { try unwrapping.unwrap($0) }
        )
    }

    private static func enclaveIdentity(name: String, service: String, log: DemoLog) throws -> RSAIdentity {
        let signer = try RSAContract.makeSigner(service: service)
        let unwrappingKey = try RSAContract.makeUnwrappingKey(service: service)
        let start = Date()
        let signingInfo = try signer.keyInfo() ?? signer.generateKey()
        let unwrappingInfo = try unwrappingKey.keyInfo() ?? unwrappingKey.generateKey()
        let seconds = String(format: "%.2f", Date().timeIntervalSince(start))
        log.add("\(name): signing key and unwrapping key ready in \(seconds) s (a stored key is reused), \(signingInfo.modulusBitCount) bits (goal 3072), protection \(signingInfo.protection)")
        log.add(signingInfo.protection == .hardwareWrapped
                ? "\(name): each private key is wrapped by a Secure Enclave key. The enclave cannot hold RSA"
                : "\(name): no Secure Enclave here, a non-extractable software key wraps each private key")
        return RSAIdentity(
            signing: RSAKeyFacts(signingInfo), unwrapping: RSAKeyFacts(unwrappingInfo),
            sign: { try signer.sign($0) }, unwrap: { try unwrappingKey.unwrap($0) }
        )
    }

    // MARK: The flow

    private static func describeContract(_ log: DemoLog) {
        log.add("library fixes: OAEP and PSS, SHA-256, MGF1 SHA-256, PSS salt 32 bytes, a 256-bit key only, exponent 65537, 2048 to 4096 bits")
        log.add("app chose: public key SubjectPublicKeyInfo, 3072 bits with a 2048 fallback, labels, envelope and payload as printed below")
    }

    private static func run(client: RSAIdentity, server: RSAIdentity, clientMode: String, log: DemoLog) throws -> String {
        describeContract(log)
        log.add("client: \(clientMode). Signing public key \(client.signing.publicKey.count) bytes (SubjectPublicKeyInfo), fingerprint \(fingerprint(client.signing.publicKey))")
        let identifier = RSAContract.demoIdentifier
        let registry = RSARegistry(log: log)

        // 1. Enroll the client signing key with proof of possession.
        let enrollChallenge = registry.issueChallenge(identifier: identifier, label: RSAContract.enrollLabel, assignKeyID: true)
        guard let signingKeyID = enrollChallenge.keyID else { throw DemoError.missingKey }
        let proof = try sign(
            label: RSAContract.enrollLabel, keyID: signingKeyID, identifier: identifier,
            challenge: enrollChallenge.value, with: client, log: log
        )
        try registry.enroll(
            info: client.signing, identifier: identifier, challenge: enrollChallenge.value,
            timestamp: proof.timestamp, proof: proof.payload
        )

        // 2. Login: the client signs a fresh challenge, the server verifies with the enrolled public key.
        let loginChallenge = registry.issueChallenge(identifier: identifier, label: RSAContract.loginLabel, assignKeyID: false)
        let login = try sign(
            label: RSAContract.loginLabel, keyID: signingKeyID, identifier: identifier,
            challenge: loginChallenge.value, with: client, log: log
        )
        log.add("client: payload \(login.payload.count) bytes = version 1 + key ID 4 + signature \(login.signature.count), as long as the modulus (\(client.signing.modulusBitCount / 8))")
        try registry.login(payload: login.payload, identifier: identifier, challenge: loginChallenge.value, timestamp: login.timestamp)
        log.add("both sides built the same message when the two fingerprints above match")

        // 3. Key wrap: the client wraps an AES key to the server and sends data under it.
        let serverParty = RSAParty(name: "server", identity: server, keyID: RSAContract.serverKeyID, log: log)
        let clientParty = RSAParty(name: "client", identity: client, keyID: RSAContract.deviceKeyID, log: log)
        log.add("registry: server public key is published under key ID \(serverParty.keyID), from an authenticated source and never from a message")

        let challenge = serverParty.issueChallenge(identifier: identifier)
        let payload = try clientParty.send(
            Data("P4ssw0rd".utf8), to: serverParty.facts, peerKeyID: serverParty.keyID,
            label: RSAContract.wrapLabel, identifier: identifier, challenge: challenge
        )
        let opened = try serverParty.receive(payload, label: RSAContract.wrapLabel, identifier: identifier, challenge: challenge)
        log.add("server: opened \"\(String(data: opened, encoding: .utf8) ?? "?")\". Both sides built the same aad when the two aad fingerprints match")

        // 4. Role swap: the server wraps to the client, the client unwraps.
        let replyChallenge = clientParty.issueChallenge(identifier: identifier)
        let reply = try serverParty.send(
            Data("welcome back".utf8), to: clientParty.facts, peerKeyID: clientParty.keyID,
            label: RSAContract.wrapReplyLabel, identifier: identifier, challenge: replyChallenge
        )
        let replyOpened = try clientParty.receive(reply, label: RSAContract.wrapReplyLabel, identifier: identifier, challenge: replyChallenge)
        log.add("client: opened \"\(String(data: replyOpened, encoding: .utf8) ?? "?")\". Either party can wrap and unwrap")

        // 5. Role swap: the server signs, the client verifies.
        let message = RSAContract.message(
            label: RSAContract.replyLabel, keyID: 0, identifier: identifier,
            challenge: loginChallenge.value, timestamp: Date()
        )
        let replySignature = try server.sign(message)
        log.add("server: signed a reply, \(replySignature.count) bytes, protection \(server.signing.protection)")
        try RSAVerifier.verify(replySignature, for: message, publicKey: server.signing.publicKey, encoding: RSAContract.publicKeyEncoding)
        log.add("client: reply verified with the server public key. Either party can sign and verify")

        return ([log.text, "", "App contract (not in the library):"] + RSAContract.wrapDecisions + RSAContract.signDecisions)
            .joined(separator: "\n")
    }

    /// Builds the message from the app's own state and signs it.
    private static func sign(
        label: String, keyID: UInt32, identifier: Data, challenge: Data,
        with party: RSAIdentity, log: DemoLog, timestamp: Date = Date()
    ) throws -> Signed {
        let message = RSAContract.message(
            label: label, keyID: keyID, identifier: identifier, challenge: challenge, timestamp: timestamp
        )
        log.add("client: message \(message.count) bytes for \"\(label)\", fingerprint \(fingerprint(message))")
        let signature = try party.sign(message)
        log.add("client: signed with PSS, \(signature.count) bytes, hashed once with SHA-256")
        return Signed(
            payload: RSAContract.payload(keyID: keyID, signature: signature),
            signature: signature, message: message, timestamp: timestamp
        )
    }
}
