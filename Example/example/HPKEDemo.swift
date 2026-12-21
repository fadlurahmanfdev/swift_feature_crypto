//
//  HPKEDemo.swift
//  example
//
//  Runs both parties of the exchange with CryptoVault. The library has one key
//  pair type and one seal function, and does not know who is the sender and who
//  is the recipient. Those roles, and everything that follows from them, are
//  in HPKEContract.swift.
//
//  Every important step adds a line to the log. The log prints public keys,
//  sizes and short fingerprints. It never prints a private key, the plaintext
//  or the ciphertext, and a real app does not either.
//

import CryptoKit
import CryptoVault
import Foundation

// MARK: - The recipient role (the server in a real app)

/// Issues a single-use challenge with a one-time public key, then consumes it,
/// opens and applies the business check. A real server also deletes expired
/// challenges on a schedule.
@available(iOS 17.0, macOS 14.0, *)
final class HPKEServer {
    struct Challenge {
        let value: Data
        let publicKey: Data
        let expiresAt: Date
    }

    struct Received {
        let infoFingerprint: String
        let aadFingerprint: String
    }

    private struct Pending {
        let identifier: Data
        let pair: HPKEKeyPair
        let expiresAt: Date
    }

    private var pending: [Data: Pending] = [:]
    private let log: DemoLog

    init(log: DemoLog) {
        self.log = log
    }

    func issueChallenge(identifier: Data, now: Date = Date()) -> Challenge {
        let value = Data((0..<16).map { _ in UInt8.random(in: .min ... .max) })
        let pair = HPKEKeyPair()
        let expiresAt = now.addingTimeInterval(HPKEContract.challengeLifetime)
        pending[value] = Pending(identifier: identifier, pair: pair, expiresAt: expiresAt)
        log.add("recipient: one-time public key \(pair.publicKey.hex)")
        log.add("recipient: challenge fingerprint \(fingerprint(value)), expires in \(Int(HPKEContract.challengeLifetime)) s")
        return Challenge(value: value, publicKey: pair.publicKey, expiresAt: expiresAt)
    }

    /// Runs the verify flow in the skill's order. Every failure throws the same
    /// error and says nothing about the cause.
    func receive(
        payload: Data,
        identifier: Data,
        challenge: Data,
        now: Date = Date()
    ) throws -> Received {
        // 1. Load the challenge and check it belongs to the identifier.
        guard let entry = pending[challenge], entry.identifier == identifier else {
            log.add("recipient: rejected, no challenge for this identifier")
            throw CryptoVaultError.decryptionFailed
        }
        log.add("recipient: challenge found for identifier")

        // 2. Consume it, even when a later check fails, so one challenge
        //    answers once.
        pending.removeValue(forKey: challenge)
        log.add("recipient: challenge consumed, it cannot be used again")

        // 3 and 4. Expiry, then the payload layout, before the library is called.
        guard entry.expiresAt > now, let sealed = HPKEContract.parse(payload) else {
            log.add("recipient: rejected, expired or malformed payload")
            throw CryptoVaultError.decryptionFailed
        }
        log.add("recipient: not expired, version \(HPKEContract.version), \(payload.count) bytes")

        // 5. Open. info and aad come from this server's own state, never from
        //    fields the sender chose.
        let info = HPKEContract.info(identifier: entry.identifier)
        let aad = HPKEContract.aad(challenge: challenge, identifier: entry.identifier)
        let received = Received(infoFingerprint: fingerprint(info), aadFingerprint: fingerprint(aad))
        log.add("recipient: info \(info.count) bytes fp \(received.infoFingerprint), aad \(aad.count) bytes fp \(received.aadFingerprint)")

        let plaintext: Data
        do {
            plaintext = try entry.pair.open(sealed, info: info, aad: aad)
        } catch {
            log.add("recipient: open failed: \(error). No plaintext returned.")
            throw error
        }
        log.add("recipient: opened \(plaintext.count) bytes")

        // 6. The key pair is gone: the library dropped the private key, and the
        //    entry was removed from the store above.
        log.add("recipient: private key dropped by the library, key pair released")

        // 7. The business check is the app's own and runs last.
        guard plaintext == HPKEContract.demoSecret else {
            log.add("recipient: business check failed")
            throw CryptoVaultError.decryptionFailed
        }
        log.add("recipient: business check passed")
        return received
    }
}

// MARK: - The sender role (the app)

@available(iOS 17.0, macOS 14.0, *)
enum HPKEDemo {
    private struct SenderMessage {
        let payload: Data
        let infoFingerprint: String
        let aadFingerprint: String
    }

    private enum DemoError: Error {
        case challengeExpired
        case shouldHaveFailed
    }

    /// Runs the exchange. With `replay`, the same payload is sent a second time
    /// and must be rejected.
    static func run(replay: Bool) throws -> String {
        let log = DemoLog("HPKE")
        let identifier = HPKEContract.demoIdentifier
        let server = HPKEServer(log: log)

        let challenge = server.issueChallenge(identifier: identifier)
        let message = try send(HPKEContract.demoSecret, to: challenge, identifier: identifier, log: log)

        let received = try server.receive(payload: message.payload, identifier: identifier, challenge: challenge.value)
        let same = received.infoFingerprint == message.infoFingerprint
            && received.aadFingerprint == message.aadFingerprint
        log.add("both sides built the same info and aad: \(same ? "yes" : "no")")

        if replay {
            log.add("sender: sending the same payload again")
            do {
                _ = try server.receive(payload: message.payload, identifier: identifier, challenge: challenge.value)
                throw DemoError.shouldHaveFailed
            } catch let error as CryptoVaultError {
                log.add("replay rejected: \(error). The error does not say why.")
            }
        }

        return ([log.text, "", "App contract (not in the library):"] + HPKEContract.decisions)
            .joined(separator: "\n")
    }

    /// The sender: check the challenge, build info and aad, seal to the public
    /// key that came with the challenge.
    private static func send(
        _ plaintext: Data,
        to challenge: HPKEServer.Challenge,
        identifier: Data,
        log: DemoLog
    ) throws -> SenderMessage {
        guard challenge.expiresAt > Date() else { throw DemoError.challengeExpired }
        log.add("sender: challenge not expired, public key \(challenge.publicKey.count) bytes")

        let info = HPKEContract.info(identifier: identifier)
        let aad = HPKEContract.aad(challenge: challenge.value, identifier: identifier)
        let infoFingerprint = fingerprint(info)
        let aadFingerprint = fingerprint(aad)
        log.add("sender: info \(info.count) bytes fp \(infoFingerprint), aad \(aad.count) bytes fp \(aadFingerprint)")

        let sealed = try HPKECipher.seal(plaintext, to: challenge.publicKey, info: info, aad: aad)
        log.add("sender: sealed \(sealed.count) bytes = enc \(HPKECipher.encapsulatedKeyByteCount) + ciphertext \(plaintext.count) + tag 16")
        log.add("sender: enc \(sealed.prefix(HPKECipher.encapsulatedKeyByteCount).hex)")

        let payload = HPKEContract.payload(sealed: sealed)
        log.add("sender: payload \(payload.count) bytes = version 1 + sealed \(sealed.count)")
        return SenderMessage(payload: payload, infoFingerprint: infoFingerprint, aadFingerprint: aadFingerprint)
    }
}
