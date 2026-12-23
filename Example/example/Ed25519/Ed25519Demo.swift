//
//  Ed25519Demo.swift
//  example
//
//  Creates a P-256 key in the Secure Enclave with CryptoVaultECIES, then an
//  Ed25519 key in software, logs both halves and a signature, encrypts the
//  private key with the P-256 key and saves it in the Keychain. A real app
//  never logs a private key.
//  A second run finds the P-256 key, skips enrollment and signs with the saved
//  keys. Saving over an existing key throws keyAlreadyExists.
//

import CryptoKit
import CryptoVault
import Foundation

enum Ed25519Demo {
    static func run() throws -> String {
        let log = DemoLog("Ed25519")

        if try CryptoVaultECIES().publicKey(tag: Ed25519Contract.keyTag) == nil {
            try enroll(log)
        } else {
            log.add("already enrolled, the saved keys are reused")
        }

        let message = Data("transfer 10 to account 42".utf8)
        log.add("message to sign (\(message.count) bytes)")

        guard let stored = try CryptoVaultKeychainManager(service: Ed25519Contract.keyService).load(account: Ed25519Contract.keyAccount) else {
            throw CryptoVaultError.keyUnavailable
        }
        log.add("encrypted private key loaded from the Keychain (\(stored.count) bytes, base64): \(stored.base64EncodedString())")

        let privateKey = try CryptoVaultECIES().decrypt(stored, tag: Ed25519Contract.keyTag)
        log.add("private key decrypted (base64): \(privateKey.base64EncodedString())")

        let signature = try CryptoVaultEd25519().sign(message, privateKey: privateKey)
        log.add("signature (\(signature.count) bytes, base64): \(signature.base64EncodedString())")

        let publicKey = try Curve25519.Signing.PrivateKey(rawRepresentation: privateKey).publicKey.rawRepresentation
        log.add("public key from the decrypted private key (base64): \(publicKey.base64EncodedString())")

        try CryptoVaultEd25519.verify(signature, for: message, publicKey: publicKey)
        log.add("signature verified with the public key")
        return log.text
    }

    /// Creates both keys and saves the wrapped Ed25519 key. Both saves throw
    /// keyAlreadyExists instead of replacing a key.
    private static func enroll(_ log: DemoLog) throws {
        let p256PublicKey = try CryptoVaultECIES().generateSecureEnclaveKey(tag: Ed25519Contract.keyTag)
        log.add("P-256 key created, public key (base64): \(p256PublicKey.base64EncodedString())")

        let key = CryptoVaultEd25519().generateKeyPair()
        log.add("Ed25519 key created in software")
        log.add("private key (base64): \(key.privateKey.base64EncodedString())")
        log.add("public key (base64): \(key.publicKey.base64EncodedString())")

        let encrypted = try CryptoVaultECIES().encrypt(key.privateKey, tag: Ed25519Contract.keyTag)
        log.add("private key encrypted with the P-256 key (\(encrypted.count) bytes, base64): \(encrypted.base64EncodedString())")

        try CryptoVaultKeychainManager(service: Ed25519Contract.keyService).save(encrypted, account: Ed25519Contract.keyAccount)
        log.add("encrypted private key saved in the Keychain, account \(Ed25519Contract.keyAccount)")
    }
}
