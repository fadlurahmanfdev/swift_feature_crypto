//
//  RSADemo.swift
//  example
//
//  Runs both parties of the RSA exchanges with CryptoVault. The library has one
//  unwrapping key, one signer, one wrapper and one verifier, and it does not
//  know who is the device and who is the server. Those roles, and everything
//  that follows from them, are in RSAContract.swift. Each important step goes
//  to the log.
//
//  Key generation takes a moment, so ContentView runs these flows off the main
//  thread.
//

import CryptoKit
import CryptoVault
import Foundation
import Security

// MARK: - A party that holds an unwrapping key

/// One party of the key transport. It holds an RSA unwrapping key, issues
/// single-use challenges, and both wraps to a peer and unwraps from one. The
/// device and the server are two instances of this one type, because the
/// library has no roles.
final class RSAParty {
    let name: String
    let keyID: UInt32
    let info: RSAKeyInfo

    private let key: RSAUnwrappingKey
    private let log: DemoLog
    private var pending: [Data: (identifier: Data, expiresAt: Date)] = [:]

    init(name: String, service: String, keyID: UInt32, log: DemoLog) throws {
        let key = try RSAContract.makeUnwrappingKey(service: service)
        let info: RSAKeyInfo
        if let existing = try key.keyInfo() {
            info = existing
            log.add("\(name): unwrapping key found, \(existing.modulusBitCount) bits, protection \(existing.protection)")
        } else {
            let start = Date()
            info = try key.generateKey()
            let seconds = String(format: "%.2f", Date().timeIntervalSince(start))
            log.add("\(name): unwrapping key created in \(seconds) s, \(info.modulusBitCount) bits (goal 3072), protection \(info.protection)")
            log.add(info.protection == .hardwareWrapped
                    ? "\(name): the private key is wrapped by a Secure Enclave key. The enclave cannot hold RSA"
                    : "\(name): no Secure Enclave here, a non-extractable software key wraps the private key")
        }
        log.add("\(name): public key \(info.publicKey.count) bytes (SubjectPublicKeyInfo), fingerprint \(fingerprint(info.publicKey))")

        self.name = name
        self.keyID = keyID
        self.info = info
        self.key = key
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
        _ plaintext: Data, to peer: RSAKeyInfo, peerKeyID: UInt32,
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
            payload, wrappedByteCount: info.modulusBitCount / 8, expectedKeyID: keyID
        ) else {
            log.add("\(name): refused, not this app's envelope for key ID \(keyID). The reply says nothing about which check failed")
            throw CryptoVaultError.decryptionFailed
        }
        log.add("\(name): envelope parsed, key ID \(keyID), wrapped \(parts.wrapped.count) bytes, sealed \(parts.sealed.count) bytes")

        let aesKey: SymmetricKey
        do {
            aesKey = try key.unwrap(parts.wrapped)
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

    func deleteKey() throws {
        try key.deleteKey()
        log.add("\(name): key deleted. Everything wrapped to it is unrecoverable")
    }
}

// MARK: - The registry role for signatures (the server in a real app)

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
    private var keys: [UInt32: RSAKeyInfo] = [:]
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
        info: RSAKeyInfo, identifier: Data, challenge: Data, timestamp: Date, proof: Data, now: Date = Date()
    ) throws {
        log.add("registry: enrollment request, \(info.modulusBitCount) bits, level \(info.protection) (the device's claim)")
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
        case shouldHaveFailed
        case missingKey
    }

    private static func describeWrapContract(_ log: DemoLog) {
        log.add("library fixes: OAEP, SHA-256, MGF1 SHA-256, empty label, a 256-bit key only, exponent 65537, 2048 to 4096 bits")
        log.add("app chose: public key SubjectPublicKeyInfo, 3072 bits with a 2048 fallback, envelope and aad as printed below")
    }

    private static func describeSignContract(_ log: DemoLog) {
        log.add("library fixes: PSS, SHA-256, MGF1 SHA-256, salt 32 bytes, message hashed once, no salt from the caller")
        log.add("app chose: public key SubjectPublicKeyInfo, 3072 bits with a 2048 fallback, labels and payload as printed below")
    }

    private static func sheet(_ log: DemoLog, _ decisions: [String]) -> String {
        ([log.text, "", "App contract (not in the library):"] + decisions).joined(separator: "\n")
    }

    // MARK: Key wrap

    static func wrap() throws -> String {
        let log = DemoLog("RSA")
        describeWrapContract(log)
        let identifier = RSAContract.demoIdentifier

        let server = try RSAParty(name: "server", service: RSAContract.serverService, keyID: RSAContract.serverKeyID, log: log)
        let device = try RSAParty(name: "device", service: RSAContract.deviceService, keyID: RSAContract.deviceKeyID, log: log)
        log.add("registry: server public key is published under key ID \(server.keyID), from an authenticated source and never from a message")

        // The device wraps to the server.
        let challenge = server.issueChallenge(identifier: identifier)
        let payload = try device.send(
            Data("P4ssw0rd".utf8), to: server.info, peerKeyID: server.keyID,
            label: RSAContract.wrapLabel, identifier: identifier, challenge: challenge
        )
        let opened = try server.receive(payload, label: RSAContract.wrapLabel, identifier: identifier, challenge: challenge)
        log.add("server: opened \"\(String(data: opened, encoding: .utf8) ?? "?")\". Both sides built the same aad when the two aad fingerprints match")

        // Wrapping the same key twice gives two different values.
        let key = AESGCMCipher.generateKey()
        let first = try RSAKeyWrapper.wrap(key, publicKey: server.info.publicKey, encoding: RSAContract.publicKeyEncoding)
        let second = try RSAKeyWrapper.wrap(key, publicKey: server.info.publicKey, encoding: RSAContract.publicKeyEncoding)
        log.add("device: wrapped one key twice, the two wrapped values differ: \(first != second). OAEP is randomized")

        // Role swap: the server wraps to the device.
        let replyChallenge = device.issueChallenge(identifier: identifier)
        let reply = try server.send(
            Data("welcome back".utf8), to: device.info, peerKeyID: device.keyID,
            label: RSAContract.wrapReplyLabel, identifier: identifier, challenge: replyChallenge
        )
        let replyOpened = try device.receive(reply, label: RSAContract.wrapReplyLabel, identifier: identifier, challenge: replyChallenge)
        log.add("device: opened \"\(String(data: replyOpened, encoding: .utf8) ?? "?")\". Either party can wrap and unwrap")

        return sheet(log, RSAContract.wrapDecisions)
    }

    // MARK: Key wrap, rejected cases

    static func wrapRejected() throws -> String {
        let log = DemoLog("RSA")
        describeWrapContract(log)
        let identifier = RSAContract.demoIdentifier
        let plaintext = Data("P4ssw0rd".utf8)

        let server = try RSAParty(name: "server", service: RSAContract.serverService, keyID: RSAContract.serverKeyID, log: log)
        let device = try RSAParty(name: "device", service: RSAContract.deviceService, keyID: RSAContract.deviceKeyID, log: log)
        let other = try RSAParty(name: "other", service: RSAContract.otherService, keyID: 3, log: log)
        let wrappedByteCount = server.info.modulusBitCount / 8

        func rejected(_ name: String, body: () throws -> Void) throws {
            log.add("--- \(name)")
            do {
                try body()
                throw DemoError.shouldHaveFailed
            } catch let error as CryptoVaultError {
                log.add("\(name): rejected, \(error). The caller cannot tell why")
            }
        }

        /// One fresh challenge and payload per case, because every attempt consumes its challenge.
        func attempt(
            sendLabel: String = RSAContract.wrapLabel,
            receiveLabel: String = RSAContract.wrapLabel,
            to peer: RSAParty? = nil,
            mutate: (inout Data) -> Void = { _ in }
        ) throws {
            let challenge = server.issueChallenge(identifier: identifier)
            let target = peer ?? server
            var payload = try device.send(
                plaintext, to: target.info, peerKeyID: target.keyID,
                label: sendLabel, identifier: identifier, challenge: challenge
            )
            mutate(&payload)
            _ = try server.receive(payload, label: receiveLabel, identifier: identifier, challenge: challenge)
        }

        let header = RSAEnvelope.headerByteCount

        // Control: the unchanged payload opens.
        log.add("--- control")
        try attempt()
        log.add("control: the valid payload is accepted")

        try rejected("wrapped to another key, with the server's key ID in the header") {
            try attempt(to: other) { $0.replaceSubrange(1..<5, with: RSAContract.serverKeyID.bigEndianBytes) }
        }
        try rejected("changed byte in the wrapped key") {
            try attempt { $0[header + 10] ^= 0x01 }
        }
        try rejected("wrapped key one byte short") {
            try attempt { $0.remove(at: header) }
        }
        try rejected("wrapped key one byte long") {
            try attempt { $0.insert(0x00, at: header) }
        }
        try rejected("wrapped key all zero") {
            try attempt { $0.replaceSubrange(header..<(header + wrappedByteCount), with: Data(repeating: 0, count: wrappedByteCount)) }
        }
        try rejected("changed AES tag") {
            try attempt { $0[$0.count - 1] ^= 0x01 }
        }
        try rejected("wrong label in the aad") {
            try attempt(receiveLabel: RSAContract.wrapReplyLabel)
        }
        try rejected("wrong key ID in the header") {
            try attempt { $0.replaceSubrange(1..<5, with: UInt32(9).bigEndianBytes) }
        }
        try rejected("payload cut off after the wrapped key") {
            try attempt { $0.removeSubrange((header + wrappedByteCount)...) }
        }

        // A public key below the size range never reaches the wrapping call.
        try rejected("public key of 1024 bits") {
            let attributes: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                kSecAttrKeySizeInBits as String: 1024,
            ]
            guard let small = SecKeyCreateRandomKey(attributes as CFDictionary, nil),
                  let pub = SecKeyCopyPublicKey(small),
                  let pkcs1 = SecKeyCopyExternalRepresentation(pub, nil) as Data?
            else {
                throw DemoError.missingKey
            }
            _ = try RSAKeyWrapper.wrap(AESGCMCipher.generateKey(), publicKey: pkcs1, encoding: .pkcs1)
        }
        try rejected("public key in the wrong encoding") {
            _ = try RSAKeyWrapper.wrap(AESGCMCipher.generateKey(), publicKey: server.info.publicKey, encoding: .pkcs1)
        }
        try rejected("AES key of 128 bits") {
            _ = try RSAKeyWrapper.wrap(SymmetricKey(size: .bits128), publicKey: server.info.publicKey, encoding: RSAContract.publicKeyEncoding)
        }

        // App-level rule: one challenge answers once.
        let challenge = server.issueChallenge(identifier: identifier)
        let payload = try device.send(
            plaintext, to: server.info, peerKeyID: server.keyID,
            label: RSAContract.wrapLabel, identifier: identifier, challenge: challenge
        )
        _ = try server.receive(payload, label: RSAContract.wrapLabel, identifier: identifier, challenge: challenge)
        try rejected("the same payload sent again (replayed challenge)") {
            _ = try server.receive(payload, label: RSAContract.wrapLabel, identifier: identifier, challenge: challenge)
        }

        // A lost key is a different failure: the caller must act on it.
        let lost = try RSAParty(name: "lost", service: RSAContract.lostService, keyID: 4, log: log)
        let lostChallenge = lost.issueChallenge(identifier: identifier)
        let lostPayload = try device.send(
            plaintext, to: lost.info, peerKeyID: lost.keyID,
            label: RSAContract.wrapLabel, identifier: identifier, challenge: lostChallenge
        )
        try lost.deleteKey()
        try rejected("the private key is lost (reinstall, restore or device change)") {
            _ = try lost.receive(lostPayload, label: RSAContract.wrapLabel, identifier: identifier, challenge: lostChallenge)
        }
        log.add("a lost key is keyUnavailable, not decryptionFailed: the app must create a new key and publish its public key again")

        return sheet(log, RSAContract.wrapDecisions)
    }

    // MARK: Signatures

    private struct Signed {
        let payload: Data
        let signature: Data
        let message: Data
        let timestamp: Date
    }

    private static func keyInfo(_ signer: RSASigner, who: String, log: DemoLog) throws -> RSAKeyInfo {
        if let existing = try signer.keyInfo() {
            log.add("\(who): signing key found, \(existing.modulusBitCount) bits, protection \(existing.protection)")
            return existing
        }
        let start = Date()
        let created = try signer.generateKey()
        let seconds = String(format: "%.2f", Date().timeIntervalSince(start))
        log.add("\(who): signing key created in \(seconds) s, \(created.modulusBitCount) bits (goal 3072), protection \(created.protection)")
        return created
    }

    /// Builds the message from the app's own state and signs it.
    private static func sign(
        label: String, keyID: UInt32, identifier: Data, challenge: Data,
        with signer: RSASigner, who: String, log: DemoLog, timestamp: Date = Date()
    ) throws -> Signed {
        let message = RSAContract.message(
            label: label, keyID: keyID, identifier: identifier, challenge: challenge, timestamp: timestamp
        )
        log.add("\(who): message \(message.count) bytes for \"\(label)\", fingerprint \(fingerprint(message))")
        let signature = try signer.sign(message)
        log.add("\(who): signed with PSS, \(signature.count) bytes, hashed once with SHA-256, checked by the library before it returned")
        return Signed(
            payload: RSAContract.payload(keyID: keyID, signature: signature),
            signature: signature, message: message, timestamp: timestamp
        )
    }

    /// Enrolls the device key with the registry. Returns the key ID.
    private static func enroll(
        _ signer: RSASigner, info: RSAKeyInfo, registry: RSARegistry, log: DemoLog
    ) throws -> UInt32 {
        let identifier = RSAContract.demoIdentifier
        let challenge = registry.issueChallenge(identifier: identifier, label: RSAContract.enrollLabel, assignKeyID: true)
        guard let keyID = challenge.keyID else { throw DemoError.missingKey }
        let proof = try sign(
            label: RSAContract.enrollLabel, keyID: keyID, identifier: identifier,
            challenge: challenge.value, with: signer, who: "device", log: log
        )
        try registry.enroll(
            info: info, identifier: identifier, challenge: challenge.value,
            timestamp: proof.timestamp, proof: proof.payload
        )
        return keyID
    }

    static func signAndVerify() throws -> String {
        let log = DemoLog("RSA")
        let registry = RSARegistry(log: log)
        let device = try RSAContract.makeSigner(service: RSAContract.deviceService)
        let identifier = RSAContract.demoIdentifier

        describeSignContract(log)
        let info = try keyInfo(device, who: "device", log: log)
        log.add("device: public key \(info.publicKey.count) bytes, fingerprint \(fingerprint(info.publicKey))")

        let keyID = try enroll(device, info: info, registry: registry, log: log)

        let challenge = registry.issueChallenge(identifier: identifier, label: RSAContract.loginLabel, assignKeyID: false)
        let login = try sign(
            label: RSAContract.loginLabel, keyID: keyID, identifier: identifier,
            challenge: challenge.value, with: device, who: "device", log: log
        )
        log.add("device: payload \(login.payload.count) bytes = version 1 + key ID 4 + signature \(login.signature.count), as long as the modulus (\(info.modulusBitCount / 8))")

        try registry.login(payload: login.payload, identifier: identifier, challenge: challenge.value, timestamp: login.timestamp)
        log.add("both sides built the same message when the two fingerprints above match")

        // A signature is not an ID: signing again gives another valid one.
        let again = try device.sign(login.message)
        log.add("device: signed the same message again, signatures differ: \(again != login.signature). PSS is randomized")
        for signature in [login.signature, again] {
            try RSAVerifier.verify(signature, for: login.message, publicKey: info.publicKey, encoding: RSAContract.publicKeyEncoding)
        }
        log.add("both signatures verify, so signature bytes must never be a message ID")

        // Role swap: the registry signs, the device verifies.
        let registrySigner = try RSAContract.makeSigner(service: RSAContract.serverService)
        let registryInfo = try keyInfo(registrySigner, who: "registry", log: log)
        let reply = RSAContract.message(
            label: RSAContract.replyLabel, keyID: 0, identifier: identifier,
            challenge: challenge.value, timestamp: Date()
        )
        let replySignature = try registrySigner.sign(reply)
        log.add("registry: signed a reply, \(replySignature.count) bytes, protection \(registryInfo.protection)")
        try RSAVerifier.verify(replySignature, for: reply, publicKey: registryInfo.publicKey, encoding: RSAContract.publicKeyEncoding)
        log.add("device: reply verified with the registry public key. Either party can sign and verify")

        return sheet(log, RSAContract.signDecisions)
    }

    // MARK: Signatures, rejected cases

    static func signRejected() throws -> String {
        let log = DemoLog("RSA")
        let registry = RSARegistry(log: log)
        let device = try RSAContract.makeSigner(service: RSAContract.deviceService)
        let identifier = RSAContract.demoIdentifier
        let encoding = RSAContract.publicKeyEncoding

        describeSignContract(log)
        let info = try keyInfo(device, who: "device", log: log)
        let keyID = try enroll(device, info: info, registry: registry, log: log)

        let message = RSAContract.message(
            label: RSAContract.loginLabel, keyID: keyID, identifier: identifier,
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

        try RSAVerifier.verify(signature, for: message, publicKey: info.publicKey, encoding: encoding)
        log.add("control: the valid signature is accepted")

        try rejected("changed byte in the message") {
            var changed = message
            changed[changed.count - 1] ^= 0x01
            try RSAVerifier.verify(signature, for: changed, publicKey: info.publicKey, encoding: encoding)
        }
        try rejected("changed byte in the signature") {
            var changed = signature
            changed[changed.count / 2] ^= 0x01
            try RSAVerifier.verify(changed, for: message, publicKey: info.publicKey, encoding: encoding)
        }
        try rejected("another key") {
            let other = try RSAContract.makeSigner(service: RSAContract.serverService)
            let otherInfo = try keyInfo(other, who: "registry", log: log)
            try RSAVerifier.verify(signature, for: message, publicKey: otherInfo.publicKey, encoding: encoding)
        }
        try rejected("signature one byte short") {
            try RSAVerifier.verify(signature.dropLast(), for: message, publicKey: info.publicKey, encoding: encoding)
        }
        try rejected("signature one byte long") {
            try RSAVerifier.verify(signature + Data([0]), for: message, publicKey: info.publicKey, encoding: encoding)
        }
        try rejected("signature above the modulus (all 0xFF)") {
            try RSAVerifier.verify(Data(repeating: 0xFF, count: signature.count), for: message, publicKey: info.publicKey, encoding: encoding)
        }
        try rejected("public key in the wrong encoding") {
            try RSAVerifier.verify(signature, for: message, publicKey: info.publicKey, encoding: .pkcs1)
        }

        // A PKCS#1 v1.5 signature is valid RSA, and the library has no v1.5
        // path. A throwaway key made with Security signs both ways.
        try signWithSecurity(message: message, log: log)

        // App-level rules on the registry.
        let wrongLabel = registry.issueChallenge(identifier: identifier, label: RSAContract.loginLabel, assignKeyID: false)
        let otherFlow = try sign(
            label: RSAContract.replyLabel, keyID: keyID, identifier: identifier,
            challenge: wrongLabel.value, with: device, who: "device", log: log
        )
        try rejected("message signed for another label") {
            try registry.login(
                payload: otherFlow.payload, identifier: identifier,
                challenge: wrongLabel.value, timestamp: otherFlow.timestamp
            )
        }

        let challenge = registry.issueChallenge(identifier: identifier, label: RSAContract.loginLabel, assignKeyID: false)
        let login = try sign(
            label: RSAContract.loginLabel, keyID: keyID, identifier: identifier,
            challenge: challenge.value, with: device, who: "device", log: log
        )
        try registry.login(payload: login.payload, identifier: identifier, challenge: challenge.value, timestamp: login.timestamp)
        try rejected("the same payload sent again (replayed challenge)") {
            try registry.login(payload: login.payload, identifier: identifier, challenge: challenge.value, timestamp: login.timestamp)
        }

        return sheet(log, RSAContract.signDecisions)
    }

    /// Signs with a throwaway key through Security, as another library would
    /// and the library does not: first with PSS, then with PKCS#1 v1.5.
    private static func signWithSecurity(message: Data, log: DemoLog) throws {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil),
              let pub = SecKeyCopyPublicKey(key),
              let pkcs1 = SecKeyCopyExternalRepresentation(pub, nil) as Data?,
              let pss = SecKeyCreateSignature(key, .rsaSignatureMessagePSSSHA256, message as CFData, nil) as Data?,
              let v15 = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, message as CFData, nil) as Data?
        else {
            throw DemoError.missingKey
        }
        log.add("security: a throwaway 2048-bit key signed the message twice, with PSS and with PKCS#1 v1.5")
        try RSAVerifier.verify(pss, for: message, publicKey: pkcs1, encoding: .pkcs1)
        log.add("control: the PSS signature of that key is accepted. Any library that signs PSS with SHA-256 and a 32-byte salt interoperates")
        do {
            try RSAVerifier.verify(v15, for: message, publicKey: pkcs1, encoding: .pkcs1)
            throw DemoError.shouldHaveFailed
        } catch let error as CryptoVaultError {
            log.add("PKCS#1 v1.5 signature of the same key: rejected, \(error). The library has no v1.5 path")
        }
    }
}
