//
//  ECDHDemo.swift
//  example
//
//  Creates the client's P-256 key in the Secure Enclave and the server's P-256
//  key pair in memory, then makes the client's shared secret from its private
//  key and the server's public key. A real app never logs a secret.
//  A second run throws keyAlreadyExists, because the client key is saved.
//

import CryptoVault
import Foundation

enum ECDHDemo {
    static func run() throws -> String {
        let log = DemoLog("ECDH")

        let clientPublicKey = try CryptoVaultECDHV2().generateSecureEnclaveKey(tag: ECDHContract.keyTag)  // throws keyAlreadyExists
        log.add("client key created, public key (base64): \(clientPublicKey.base64EncodedString())")

        let server = CryptoVaultECDHV2().generateKeyPair()
        log.add("server key pair created in memory, public key (base64): \(server.publicKey.base64EncodedString())")

        let clientSecret = try CryptoVaultECDHV2().sharedSecret(tag: ECDHContract.keyTag, peerPublicKey: server.publicKey)
        log.add("client secret = client private + server public (\(clientSecret.count) bytes, base64): \(clientSecret.base64EncodedString())")

        let serverSecret = try CryptoVaultECDHV2().sharedSecret(privateKey: server.privateKey, peerPublicKey: clientPublicKey)
        log.add("server secret = server private + client public (\(serverSecret.count) bytes, base64): \(serverSecret.base64EncodedString())")

        log.add("client secret == server secret: \(clientSecret == serverSecret)")
        return log.text
    }
}
