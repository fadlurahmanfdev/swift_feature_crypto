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

    private struct Pending {
        let identifier: Data
        let pair: CryptoVaultHPKE
        let expiresAt: Date
    }

    private var pending: [Data: Pending] = [:]
    private let log: DemoLog

    init(log: DemoLog) {
        self.log = log
    }

    func issueChallenge(identifier: Data, now: Date = Date()) -> Challenge {
        let value = Data((0..<16).map { _ in UInt8.random(in: .min ... .max) })
        let pair = CryptoVaultHPKE()
        let expiresAt = now.addingTimeInterval(HPKEContract.challengeLifetime)
        pending[value] = Pending(identifier: identifier, pair: pair, expiresAt: expiresAt)
        log.add("server: one-time public key \(pair.publicKey.hex)")
        log.add("server: challenge \(value.hex)")
        return Challenge(value: value, publicKey: pair.publicKey, expiresAt: expiresAt)
    }

    /// Consumes the challenge first, even when a later check fails, so one
    /// challenge answers once. Every failure throws the same error and says
    /// nothing about the cause. `info` and `aad` come from this server's own
    /// state, never from fields the client chose.
    func receive(payload: Data, identifier: Data, challenge: Data, now: Date = Date()) throws -> Data {
        guard let entry = pending.removeValue(forKey: challenge),
              entry.identifier == identifier,
              entry.expiresAt > now,
              let sealed = HPKEContract.parse(payload)
        else {
            throw CryptoVaultError.decryptionFailed
        }
        let info = HPKEContract.info(identifier: entry.identifier)
        let aad = HPKEContract.aad(challenge: challenge, identifier: entry.identifier)
        let plaintext = try entry.pair.open(sealed, info: info, aad: aad)

        // The business check is the app's own and runs last.
        guard plaintext == HPKEContract.demoSecret else {
            throw CryptoVaultError.decryptionFailed
        }
        return plaintext
    }
}

// MARK: - The client role (the app)

@available(iOS 17.0, macOS 14.0, *)
enum HPKEDemo {
    private enum DemoError: Error {
        case challengeExpired
    }

    /// The client seals to the server's one-time public key, the server opens.
    static func run() throws -> String {
        let log = DemoLog("HPKE")
        let identifier = HPKEContract.demoIdentifier
        let server = HPKEServer(log: log)

        let challenge = server.issueChallenge(identifier: identifier)
        let payload = try send(HPKEContract.demoSecret, to: challenge, identifier: identifier, log: log)

        let opened = try server.receive(payload: payload, identifier: identifier, challenge: challenge.value)
        log.add("server decrypted: \(opened.text)")
        return log.text
    }

    /// The client: check the challenge, build info and aad, seal to the public
    /// key that came with the challenge.
    private static func send(
        _ plaintext: Data, to challenge: HPKEServer.Challenge, identifier: Data, log: DemoLog
    ) throws -> Data {
        guard challenge.expiresAt > Date() else { throw DemoError.challengeExpired }

        let info = HPKEContract.info(identifier: identifier)
        let aad = HPKEContract.aad(challenge: challenge.value, identifier: identifier)
        let sealed = try CryptoVaultHPKE.seal(plaintext, to: challenge.publicKey, info: info, aad: aad)
        let payload = HPKEContract.payload(sealed: sealed)

        let encEnd = 1 + CryptoVaultHPKE.encapsulatedKeyByteCount, tagStart = payload.count - 16
        log.add("plain text: \(plaintext.text)")
        log.add("payload (base64): \(payload.base64EncodedString())")
        log.add("  plain, in the payload: version \(payload[0]), encapsulated key \(payload.subdata(in: 1..<encEnd).hex)")
        log.add("  plain, not in the payload (info): label \(HPKEContract.label), identifier \(identifier.text), flow \(HPKEContract.flow)")
        log.add("  plain, not in the payload (aad): version \(HPKEContract.version), challenge \(challenge.value.hex), identifier \(identifier.text)")
        log.add("  encrypted: ciphertext \(payload.subdata(in: encEnd..<tagStart).hex), tag \(payload.subdata(in: tagStart..<payload.count).hex)")
        return payload
    }
}
