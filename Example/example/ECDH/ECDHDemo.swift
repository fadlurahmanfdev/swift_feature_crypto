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
        let pair: X25519KeyPair
        let expiresAt: Date
    }

    private var pending: [Data: Pending] = [:]
    private let log: DemoLog

    init(log: DemoLog) {
        self.log = log
    }

    func issueChallenge(identifier: Data, now: Date = Date()) -> Challenge {
        let value = Data((0..<16).map { _ in UInt8.random(in: .min ... .max) })
        let pair = X25519KeyPair()
        let expiresAt = now.addingTimeInterval(ECDHContract.challengeLifetime)
        pending[value] = Pending(identifier: identifier, pair: pair, expiresAt: expiresAt)
        log.add("recipient: one-time public key \(pair.publicKey.hex)")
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
            log.add("recipient: key for \"\(purpose)\" fingerprint \(fingerprint(derived))")
            return derived
        }

        let plaintext = try AESGCMCipher.decrypt(
            message.sealed,
            using: key(for: ECDHContract.senderToRecipient),
            authenticating: ECDHContract.aad(
                identifier: identifier, challenge: challenge, direction: ECDHContract.senderToRecipient
            )
        )
        let reply = try AESGCMCipher.encrypt(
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
        let message = try send(Data("P4ssw0rd".utf8), to: challenge, identifier: identifier, log: log)
        log.add("sender: payload \(message.payload.count) bytes (version, \(X25519KeyPair.publicKeyByteCount)-byte key, sealed)")

        let answer = try server.receive(payload: message.payload, identifier: identifier, challenge: challenge.value)
        log.add("recipient opened: \(String(data: answer.plaintext, encoding: .utf8) ?? "?")")

        let reply = try AESGCMCipher.decrypt(
            answer.reply,
            using: message.replyKey,
            authenticating: ECDHContract.aad(
                identifier: identifier, challenge: challenge.value, direction: ECDHContract.recipientToSender
            )
        )
        log.add("sender opened reply: \(String(data: reply, encoding: .utf8) ?? "?")")

        return ([log.text, "", "App contract (not in the library):"] + ECDHContract.decisions)
            .joined(separator: "\n")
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

        let pair = X25519KeyPair()
        log.add("sender: ephemeral public key \(pair.publicKey.hex)")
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
            log.add("sender: key for \"\(purpose)\" fingerprint \(fingerprint(derived))")
            return derived
        }

        let sealed = try AESGCMCipher.encrypt(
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

    // MARK: Secure Enclave

    /// The client holds a P-256 key in the Secure Enclave, which holds P-256
    /// keys only. The server (a variable) makes a one-time P-256 pair for the
    /// message, agrees with the client's public key, derives one key per
    /// direction and seals. The client agrees inside the enclave, opens and
    /// answers under the other direction key.
    static func secureEnclave() throws -> String {
        let log = DemoLog("ECDH")
        let identifier = ECDHContract.demoIdentifier
        let suite = ECDHContract.Suite.p256

        let client = try P256AgreementKey(configuration: P256AgreementConfiguration(
            service: ECDHContract.clientService, requireHardware: ECDHContract.requireHardware
        ))
        let info = try client.keyInfo() ?? client.generateKey()
        log.add("client: P-256 key ready (a stored key is reused), protection \(info.protection)")
        log.add(info.protection == .hardware
                ? "client: the private key was made inside the Secure Enclave and never leaves the chip"
                : "client: no Secure Enclave here, a non-extractable software key stands in")
        log.add("client: public key \(info.publicKey.count) bytes (SEC 1 uncompressed) \(info.publicKey.hex)")
        log.add("server: has the client public key from an authenticated source, never from a message")

        // The client receives, so it issues the single-use challenge.
        let challenge = Data((0..<16).map { _ in UInt8.random(in: .min ... .max) })
        var pending: Set<Data> = [challenge]
        log.add("client: challenge \(challenge.hex), single use, \(Int(ECDHContract.challengeLifetime)) seconds")

        // The server: a one-time pair, agree, derive per direction, seal.
        let serverPair = P256KeyPair()
        log.add("server: one-time public key \(serverPair.publicKey.hex)")
        let serverAgreement = try serverPair.agree(with: info.publicKey)
        func derive(_ agreement: P256KeyAgreement, who: String, purpose: String) -> SymmetricKey {
            let key = agreement.deriveKey(
                salt: ECDHContract.salt,
                info: ECDHContract.info(
                    senderPublicKey: serverPair.publicKey,
                    recipientPublicKey: info.publicKey,
                    identifier: identifier,
                    challenge: challenge,
                    purpose: purpose
                )
            )
            log.add("\(who): key for \"\(purpose)\" fingerprint \(fingerprint(key))")
            return key
        }
        let sealed = try AESGCMCipher.encrypt(
            Data("welcome back".utf8),
            using: derive(serverAgreement, who: "server", purpose: ECDHContract.senderToRecipient),
            authenticating: ECDHContract.aad(
                identifier: identifier, challenge: challenge, direction: ECDHContract.senderToRecipient, suite: suite
            )
        )
        let replyKey = derive(serverAgreement, who: "server", purpose: ECDHContract.recipientToSender)
        let payload = ECDHContract.payload(senderPublicKey: serverPair.publicKey, sealed: sealed, suite: suite)
        log.add("server: payload \(payload.count) bytes (version, \(P256KeyPair.publicKeyByteCount)-byte key, sealed)")

        // The client: consume the challenge, agree in the enclave, derive, open, answer.
        guard pending.remove(challenge) != nil,
              let message = ECDHContract.parse(payload, suite: suite)
        else {
            throw CryptoVaultError.decryptionFailed
        }
        log.add("client: challenge consumed, payload parsed")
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
        let opened = try AESGCMCipher.decrypt(
            message.sealed,
            using: clientKey(ECDHContract.senderToRecipient),
            authenticating: ECDHContract.aad(
                identifier: identifier, challenge: challenge, direction: ECDHContract.senderToRecipient, suite: suite
            )
        )
        log.add("client opened: \(String(data: opened, encoding: .utf8) ?? "?")")

        let replyAAD = ECDHContract.aad(
            identifier: identifier, challenge: challenge, direction: ECDHContract.recipientToSender, suite: suite
        )
        let reply = try AESGCMCipher.encrypt(
            Data("received".utf8), using: clientKey(ECDHContract.recipientToSender), authenticating: replyAAD
        )
        let replyOpened = try AESGCMCipher.decrypt(reply, using: replyKey, authenticating: replyAAD)
        log.add("server opened reply: \(String(data: replyOpened, encoding: .utf8) ?? "?")")

        return ([log.text, "", "App contract (not in the library):"] + ECDHContract.p256Decisions)
            .joined(separator: "\n")
    }
}
