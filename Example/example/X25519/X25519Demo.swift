//
//  X25519Demo.swift
//  example
//
//  Creates two X25519 key pairs in memory, one for the ephemeral side and one
//  for the recipient, then makes the shared secret on both sides. A real app
//  never logs a private key or a secret.
//

import CryptoKit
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

        // The shared secret is not a key. Each side derives the AES key with HKDF.
        let ephemeralKey = CryptoVaultX25519V2.deriveKey(sharedSecret: ephemeralSecret, salt: X25519Contract.hkdfSalt, info: X25519Contract.hkdfInfo)
        let recipientKey = CryptoVaultX25519V2.deriveKey(sharedSecret: recipientSecret, salt: X25519Contract.hkdfSalt, info: X25519Contract.hkdfInfo)
        let ephemeralKeyBytes = ephemeralKey.withUnsafeBytes { Data($0) }
        let recipientKeyBytes = recipientKey.withUnsafeBytes { Data($0) }
        log.add("ephemeral AES key (\(ephemeralKeyBytes.count) bytes, base64): \(ephemeralKeyBytes.base64EncodedString())")
        log.add("recipient AES key (\(recipientKeyBytes.count) bytes, base64): \(recipientKeyBytes.base64EncodedString())")
        log.add("ephemeral AES key == recipient AES key: \(ephemeralKeyBytes == recipientKeyBytes)")

        let plaintext = "P4ssw0rd!"
        let encrypted = try CryptoVaultAES.encrypt(Data(plaintext.utf8), using: ephemeralKey)
        log.add("ephemeral encrypted \"\(plaintext)\" with the ephemeral AES key (base64): \(encrypted.base64EncodedString())")

        let decrypted = try CryptoVaultAES.decrypt(encrypted, using: recipientKey)
        log.add("recipient decrypted with the recipient AES key: \(String(decoding: decrypted, as: UTF8.self))")
        return log.text
    }
}
