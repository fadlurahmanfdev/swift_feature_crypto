//
//  ECDHDemo.swift
//  example
//
//  Creates the client's P-256 key in the Secure Enclave and the server's P-256
//  key pair in memory, then makes the client's shared secret from its private
//  key and the server's public key. A real app never logs a secret.
//  A second run throws keyAlreadyExists, because the client key is saved.
//

import CryptoKit
import CryptoVault
import Foundation

enum ECDHDemo {
    static func run() throws -> String {
        let log = DemoLog("ECDH")

        let clientPublicKey = try CryptoVaultECDH().generateSecureEnclaveKey(tag: ECDHContract.keyTag)  // throws keyAlreadyExists
        log.add("client key created, public key (base64): \(clientPublicKey.base64EncodedString())")

        let server = CryptoVaultECDH().generateKeyPair()
        log.add("server key pair created in memory, public key (base64): \(server.publicKey.base64EncodedString())")

        let clientSecret = try CryptoVaultECDH().sharedSecret(tag: ECDHContract.keyTag, peerPublicKey: server.publicKey)
        log.add("client secret = client private + server public (\(clientSecret.count) bytes, base64): \(clientSecret.base64EncodedString())")

        let serverSecret = try CryptoVaultECDH().sharedSecret(privateKey: server.privateKey, peerPublicKey: clientPublicKey)
        log.add("server secret = server private + client public (\(serverSecret.count) bytes, base64): \(serverSecret.base64EncodedString())")

        log.add("client secret == server secret: \(clientSecret == serverSecret)")

        // The shared secret is not a key. Each side derives the AES key with HKDF.
        // ECDH does not prove who sent a public key. A real app authenticates both,
        // for example with a signature.
        let info = ECDHContract.hkdfInfo(clientPublicKey: clientPublicKey, serverPublicKey: server.publicKey)
        let clientKey = CryptoVaultECDH.deriveKey(sharedSecret: clientSecret, salt: ECDHContract.hkdfSalt, info: info)
        let serverKey = CryptoVaultECDH.deriveKey(sharedSecret: serverSecret, salt: ECDHContract.hkdfSalt, info: info)
        let clientKeyBytes = clientKey.withUnsafeBytes { Data($0) }
        let serverKeyBytes = serverKey.withUnsafeBytes { Data($0) }
        log.add("client AES key (\(clientKeyBytes.count) bytes, base64): \(clientKeyBytes.base64EncodedString())")
        log.add("server AES key (\(serverKeyBytes.count) bytes, base64): \(serverKeyBytes.base64EncodedString())")
        log.add("client AES key == server AES key: \(clientKeyBytes == serverKeyBytes)")

        let plaintext = "P4ssw0rd!"
        let encrypted = try CryptoVaultAES.encrypt(Data(plaintext.utf8), using: clientKey)
        log.add("client encrypted \"\(plaintext)\" with the client AES key (base64): \(encrypted.base64EncodedString())")

        let decrypted = try CryptoVaultAES.decrypt(encrypted, using: serverKey)
        log.add("server decrypted with the server AES key: \(String(decoding: decrypted, as: UTF8.self))")
        return log.text
    }
}
