//
//  ECDHDemo.swift
//  example
//
//  Runs both parties of the exchange with CryptoVault. The library has one
//  key pair type and does not know who is the sender and who is the recipient.
//  Those roles, and everything that follows from them, are in ECDHContract.swift.
//

import CryptoKit
import CryptoVault
import Foundation

// MARK: - The recipient role (the server in a real app)

/// Issues a single-use challenge with a one-time public key, then agrees,
/// derives and opens. The library drops the private key on the first
/// agreement. A real server also deletes expired challenges on a schedule.
final class DemoServer {
    struct Challenge {
        let value: Data
        let publicKey: Data
        let expiresAt: Date
    }

    private struct Pending {
        let identifier: Data
        let pair: CryptoVaultX25519
        let expiresAt: Date
    }

    private var pending: [Data: Pending] = [:]
    private let log: DemoLog

    init(log: DemoLog) {
        self.log = log
    }

    func issueChallenge(identifier: Data, now: Date = Date()) -> Challenge {
        let value = Data((0..<16).map { _ in UInt8.random(in: .min ... .max) })
        let pair = CryptoVaultX25519()
        let expiresAt = now.addingTimeInterval(ECDHContract.challengeLifetime)
        pending[value] = Pending(identifier: identifier, pair: pair, expiresAt: expiresAt)
        log.add("server: one-time public key \(pair.publicKey.hex)")
        return Challenge(value: value, publicKey: pair.publicKey, expiresAt: expiresAt)
    }

    /// Opens the sender's payload and answers under the other direction key.
    /// Every failure throws the same error and says nothing about the cause.
    func receive(
        payload: Data,
        identifier: Data,
        challenge: Data,
        now: Date = Date()
    ) throws -> (plaintext: Data, reply: Data) {
        // Consume first, even when a later check fails, so one challenge
        // answers once.
        guard let entry = pending.removeValue(forKey: challenge),
              entry.identifier == identifier,
              entry.expiresAt > now,
              let message = ECDHContract.parse(payload),
              let agreement = try? entry.pair.agree(with: message.senderPublicKey)
        else {
            throw CryptoVaultError.decryptionFailed
        }

        // Built from this server's own state and the parsed key, never from
        // fields the sender chose.
        func key(for purpose: String) -> SymmetricKey {
            let derived = agreement.deriveKey(
                salt: ECDHContract.salt,
                info: ECDHContract.info(
                    senderPublicKey: message.senderPublicKey,
                    recipientPublicKey: entry.pair.publicKey,
                    identifier: entry.identifier,
                    challenge: challenge,
                    purpose: purpose
                )
            )
            log.add("server: key for \"\(purpose)\" (base64): \(derived.withUnsafeBytes { Data($0) }.base64EncodedString())")
            return derived
        }

        let plaintext = try CryptoVaultAES.decrypt(
            message.sealed,
            using: key(for: ECDHContract.senderToRecipient),
            authenticating: ECDHContract.aad(
                identifier: identifier, challenge: challenge, direction: ECDHContract.senderToRecipient
            )
        )
        let reply = try CryptoVaultAES.encrypt(
            Data("received".utf8),
            using: key(for: ECDHContract.recipientToSender),
            authenticating: ECDHContract.aad(
                identifier: identifier, challenge: challenge, direction: ECDHContract.recipientToSender
            )
        )
        return (plaintext, reply)
    }
}

// MARK: - The sender role (the app)

enum ECDHDemo {
    private struct SenderMessage {
        let payload: Data
        let replyKey: SymmetricKey
    }

    private enum DemoError: Error {
        case challengeExpired
    }

    /// The software flow: X25519 keys in memory on both sides. Runs the
    /// one-shot exchange and returns the text for the result sheet.
    static func run() throws -> String {
        let log = DemoLog("ECDH")
        let identifier = ECDHContract.demoIdentifier
        let server = DemoServer(log: log)

        let challenge = server.issueChallenge(identifier: identifier)
        let plaintext = Data("P4ssw0rd".utf8)
        let message = try send(plaintext, to: challenge, identifier: identifier, log: log)
        describe(
            message.payload, plaintext: plaintext, publicKeyByteCount: CryptoVaultX25519.publicKeyByteCount,
            identifier: identifier, challenge: challenge.value, log: log
        )

        let answer = try server.receive(payload: message.payload, identifier: identifier, challenge: challenge.value)
        log.add("server decrypted: \(answer.plaintext.text)")

        let reply = try CryptoVaultAES.decrypt(
            answer.reply,
            using: message.replyKey,
            authenticating: ECDHContract.aad(
                identifier: identifier, challenge: challenge.value, direction: ECDHContract.recipientToSender
            )
        )
        log.add("client decrypted reply: \(reply.text)")
        return log.text
    }

    /// The sender: check the challenge, agree with a fresh ephemeral pair,
    /// derive one key per purpose, seal.
    private static func send(
        _ plaintext: Data,
        to challenge: DemoServer.Challenge,
        identifier: Data,
        log: DemoLog
    ) throws -> SenderMessage {
        guard challenge.expiresAt > Date() else { throw DemoError.challengeExpired }

        let pair = CryptoVaultX25519()
        log.add("client: one-time public key \(pair.publicKey.hex)")
        let agreement = try pair.agree(with: challenge.publicKey)
        func key(for purpose: String) -> SymmetricKey {
            let derived = agreement.deriveKey(
                salt: ECDHContract.salt,
                info: ECDHContract.info(
                    senderPublicKey: pair.publicKey,
                    recipientPublicKey: challenge.publicKey,
                    identifier: identifier,
                    challenge: challenge.value,
                    purpose: purpose
                )
            )
            log.add("client: key for \"\(purpose)\" (base64): \(derived.withUnsafeBytes { Data($0) }.base64EncodedString())")
            return derived
        }

        let sealed = try CryptoVaultAES.encrypt(
            plaintext,
            using: key(for: ECDHContract.senderToRecipient),
            authenticating: ECDHContract.aad(
                identifier: identifier, challenge: challenge.value, direction: ECDHContract.senderToRecipient
            )
        )
        return SenderMessage(
            payload: ECDHContract.payload(senderPublicKey: pair.publicKey, sealed: sealed),
            replyKey: key(for: ECDHContract.recipientToSender)
        )
    }

    /// What is in a payload: the plain header, the plain aad that is not in
    /// it, and the encrypted part.
    private static func describe(
        _ payload: Data, plaintext: Data, publicKeyByteCount: Int, identifier: Data, challenge: Data, log: DemoLog
    ) {
        let keyEnd = 1 + publicKeyByteCount, nonceEnd = keyEnd + 12, tagStart = payload.count - 16
        log.add("plain text: \(plaintext.text)")
        log.add("payload (base64): \(payload.base64EncodedString())")
        log.add("  plain, in the payload: version \(payload[0]), sender public key \(payload.subdata(in: 1..<keyEnd).hex), nonce \(payload.subdata(in: keyEnd..<nonceEnd).hex)")
        log.add("  plain, not in the payload (aad): label \(ECDHContract.label), identifier \(identifier.text), challenge \(challenge.hex), direction \(ECDHContract.senderToRecipient)")
        log.add("  encrypted: ciphertext \(payload.subdata(in: nonceEnd..<tagStart).hex), tag \(payload.subdata(in: tagStart..<payload.count).hex)")
    }

    // MARK: Secure Enclave

    /// The client holds a P-256 key in the Secure Enclave, which holds P-256
    /// keys only. The server (a variable) makes a one-time P-256 pair for the
    /// message, agrees with the client's public key, derives one key per
    /// direction and seals. The client agrees inside the enclave, opens and
    /// answers under the other direction key.
    static func secureEnclave() throws -> String {
        let log = DemoLog("ECDH")
        try log.requireSecureEnclave()
        let identifier = ECDHContract.demoIdentifier
        let suite = ECDHContract.Suite.p256

        let client = try CryptoVaultECDH(configuration: CryptoVaultECDHConfiguration(
            service: ECDHContract.clientService, requireHardware: ECDHContract.requireHardware,
            publicKeyEncoding: ECDHContract.p256PublicKeyEncoding
        ))
        let info = try client.keyInfo() ?? client.generateKey()
        log.add("client key: made inside the Secure Enclave (\(info.protection)), public key (base64): \(info.publicKey.base64EncodedString())")

        // The client receives, so it issues the single-use challenge.
        let challenge = Data((0..<16).map { _ in UInt8.random(in: .min ... .max) })
        var pending: Set<Data> = [challenge]
        log.add("client: challenge \(challenge.hex)")

        // The server: a one-time key (made, used once and deleted), agree,
        // derive per direction, seal. The key is stored like any other, so the
        // one-time rule is the app's: it deletes the key after this exchange.
        let server = try CryptoVaultECDH(configuration: CryptoVaultECDHConfiguration(
            service: ECDHContract.serverService, requireHardware: ECDHContract.requireHardware,
            publicKeyEncoding: ECDHContract.p256PublicKeyEncoding
        ))
        try server.deleteKey()
        let serverInfo = try server.generateKey()
        defer { try? server.deleteKey() }
        log.add("server: one-time public key \(serverInfo.publicKey.hex)")
        let serverAgreement = try server.agree(with: info.publicKey)
        func derive(_ agreement: CryptoVaultECDHAgreement, who: String, purpose: String) -> SymmetricKey {
            let key = agreement.deriveKey(
                salt: ECDHContract.salt,
                info: ECDHContract.info(
                    senderPublicKey: serverInfo.publicKey,
                    recipientPublicKey: info.publicKey,
                    identifier: identifier,
                    challenge: challenge,
                    purpose: purpose
                )
            )
            log.add("\(who): key for \"\(purpose)\" (base64): \(key.withUnsafeBytes { Data($0) }.base64EncodedString())")
            return key
        }
        let plaintext = Data("welcome back".utf8)
        let sealed = try CryptoVaultAES.encrypt(
            plaintext,
            using: derive(serverAgreement, who: "server", purpose: ECDHContract.senderToRecipient),
            authenticating: ECDHContract.aad(
                identifier: identifier, challenge: challenge, direction: ECDHContract.senderToRecipient, suite: suite
            )
        )
        let replyKey = derive(serverAgreement, who: "server", purpose: ECDHContract.recipientToSender)
        let payload = ECDHContract.payload(senderPublicKey: serverInfo.publicKey, sealed: sealed, suite: suite)
        describe(
            payload, plaintext: plaintext, publicKeyByteCount: ECDHContract.p256PublicKeyEncoding.byteCount,
            identifier: identifier, challenge: challenge, log: log
        )

        // The client: consume the challenge, agree in the enclave, derive, open, answer.
        guard pending.remove(challenge) != nil,
              let message = ECDHContract.parse(payload, suite: suite)
        else {
            throw CryptoVaultError.decryptionFailed
        }
        let clientAgreement = try client.agree(with: message.senderPublicKey)
        func clientKey(_ purpose: String) -> SymmetricKey {
            let key = clientAgreement.deriveKey(
                salt: ECDHContract.salt,
                info: ECDHContract.info(
                    senderPublicKey: message.senderPublicKey,
                    recipientPublicKey: info.publicKey,
                    identifier: identifier,
                    challenge: challenge,
                    purpose: purpose
                )
            )
            log.add("client: key for \"\(purpose)\" fingerprint \(fingerprint(key))")
            return key
        }
        let opened = try CryptoVaultAES.decrypt(
            message.sealed,
            using: clientKey(ECDHContract.senderToRecipient),
            authenticating: ECDHContract.aad(
                identifier: identifier, challenge: challenge, direction: ECDHContract.senderToRecipient, suite: suite
            )
        )
        log.add("client decrypted: \(opened.text)")

        let replyAAD = ECDHContract.aad(
            identifier: identifier, challenge: challenge, direction: ECDHContract.recipientToSender, suite: suite
        )
        let reply = try CryptoVaultAES.encrypt(
            Data("received".utf8), using: clientKey(ECDHContract.recipientToSender), authenticating: replyAAD
        )
        let replyOpened = try CryptoVaultAES.decrypt(reply, using: replyKey, authenticating: replyAAD)
        log.add("server decrypted reply: \(replyOpened.text)")
        return log.text
    }
}
