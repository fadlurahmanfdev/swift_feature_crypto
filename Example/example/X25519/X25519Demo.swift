//
//  X25519Demo.swift
//  example
//
//  Creates two X25519 key pairs in memory, one for the ephemeral side and one
//  for the recipient, then makes the shared secret on both sides. A real app
//  never logs a private key or a secret.
//

import CryptoVault
import Foundation

enum X25519Demo {
    static func run() throws -> String {
        let log = DemoLog("X25519")

        let ephemeral = CryptoVaultX25519V2().generateKeyPair()
        log.add("ephemeral private key (\(ephemeral.privateKey.count) bytes, base64): \(ephemeral.privateKey.base64EncodedString())")
        log.add("ephemeral public key (\(ephemeral.publicKey.count) bytes, base64): \(ephemeral.publicKey.base64EncodedString())")

        let recipient = CryptoVaultX25519V2().generateKeyPair()
        log.add("recipient private key (\(recipient.privateKey.count) bytes, base64): \(recipient.privateKey.base64EncodedString())")
        log.add("recipient public key (\(recipient.publicKey.count) bytes, base64): \(recipient.publicKey.base64EncodedString())")

        let ephemeralSecret = try CryptoVaultX25519V2().sharedSecret(privateKey: ephemeral.privateKey, peerPublicKey: recipient.publicKey)
        log.add("ephemeral secret = ephemeral private + recipient public (\(ephemeralSecret.count) bytes, base64): \(ephemeralSecret.base64EncodedString())")

        let recipientSecret = try CryptoVaultX25519V2().sharedSecret(privateKey: recipient.privateKey, peerPublicKey: ephemeral.publicKey)
        log.add("recipient secret = recipient private + ephemeral public (\(recipientSecret.count) bytes, base64): \(recipientSecret.base64EncodedString())")

        log.add("ephemeral secret == recipient secret: \(ephemeralSecret == recipientSecret)")
        return log.text
    }
}
