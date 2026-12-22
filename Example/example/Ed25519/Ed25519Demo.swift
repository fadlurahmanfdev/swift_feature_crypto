//
//  Ed25519Demo.swift
//  example
//
//  Creates a P-256 key in the Secure Enclave with CryptoVaultP256V2, then an
//  Ed25519 key in software, logs both halves and a signature, encrypts the
//  private key with the P-256 key and saves it in the Keychain. A real app
//  never logs a private key.
//  A second run throws keyAlreadyExists, because the P-256 key is saved.
//

import CryptoKit
import CryptoVault
import Foundation

enum Ed25519Demo {
    static func run() throws -> String {
        let log = DemoLog("Ed25519")

        let p256PublicKey = try CryptoVaultP256V2().generateKey(tag: Ed25519Contract.keyTag)  // throws keyAlreadyExists
        log.add("P-256 key created, public key (base64): \(p256PublicKey.base64EncodedString())")

        let key = CryptoVaultEd25519V2().generateKeyPair()
        log.add("Ed25519 key created in software")
        log.add("private key (base64): \(key.privateKey.base64EncodedString())")
        log.add("public key (base64): \(key.publicKey.base64EncodedString())")

        let signature = try CryptoVaultEd25519V2().sign(Data("P4ssw0rd!".utf8), privateKey: key.privateKey)
        log.add("signature of \"P4ssw0rd!\" (\(signature.count) bytes, base64): \(signature.base64EncodedString())")

        let encrypted = try CryptoVaultP256V2().encrypt(key.privateKey, tag: Ed25519Contract.keyTag)
        log.add("private key encrypted with the P-256 key (\(encrypted.count) bytes, base64): \(encrypted.base64EncodedString())")

        try CryptoVaultKeychainDataStoreV2().save(encrypted, account: Ed25519Contract.keyAccount)
        log.add("encrypted private key saved in the Keychain, account \(Ed25519Contract.keyAccount)")

        let stored = try CryptoVaultKeychainDataStoreV2().load(account: Ed25519Contract.keyAccount)
        log.add("encrypted private key loaded from the Keychain, same as saved: \(stored == encrypted), base64: \(stored?.base64EncodedString() ?? "nil")")

        let decrypted = try CryptoVaultP256V2().decrypt(stored ?? Data(), tag: Ed25519Contract.keyTag)
        log.add("decrypted private key (base64): \(decrypted.base64EncodedString()), same as created: \(decrypted == key.privateKey)")
        let loadedKey = try Curve25519.Signing.PrivateKey(rawRepresentation: decrypted)
        log.add("public key from the decrypted private key (base64): \(loadedKey.publicKey.rawRepresentation.base64EncodedString()), same as created: \(loadedKey.publicKey.rawRepresentation == key.publicKey)")

        try CryptoVaultEd25519V2.verify(signature, for: Data("P4ssw0rd!".utf8), publicKey: loadedKey.publicKey.rawRepresentation)
        log.add("signature verified with the loaded public key")
        return log.text
    }
}
