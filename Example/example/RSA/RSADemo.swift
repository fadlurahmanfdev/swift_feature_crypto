//
//  RSADemo.swift
//  example
//
//  Creates a P-256 key in the Secure Enclave with CryptoVaultP256V2, then an
//  RSA key pair in software, logs both halves, encrypts a text with the
//  public key and signs it with the private key, then encrypts the private
//  key with the P-256 key and saves it in the Keychain. It then loads and
//  decrypts the private key, opens the text and verifies the signature. A real
//  app never logs a private key.
//  A second run throws keyAlreadyExists, because the P-256 key is saved.
//

import CryptoVault
import Foundation

enum RSADemo {
    static func run() throws -> String {
        let log = DemoLog("RSA")

        let p256PublicKey = try CryptoVaultP256V2().generateKey(tag: RSAContract.keyTag)  // throws keyAlreadyExists
        log.add("P-256 key created, public key (base64): \(p256PublicKey.base64EncodedString())")

        let key = try CryptoVaultRSAV2().generateKeyPair()
        log.add("RSA key created in software")
        log.add("private key (\(key.privateKey.count) bytes, base64): \(key.privateKey.base64EncodedString())")
        log.add("public key (\(key.publicKey.count) bytes, base64): \(key.publicKey.base64EncodedString())")

        let encrypted = try CryptoVaultRSAV2.encrypt(RSAContract.plaintext, publicKey: key.publicKey)
        log.add("encrypted \"\(RSAContract.plaintext.text)\" (\(encrypted.count) bytes, base64): \(encrypted.base64EncodedString())")

        let signature = try CryptoVaultRSAV2().sign(RSAContract.plaintext, privateKey: key.privateKey)
        log.add("signature of \"\(RSAContract.plaintext.text)\" (\(signature.count) bytes, base64): \(signature.base64EncodedString())")

        let encryptedKey = try CryptoVaultP256V2().encrypt(key.privateKey, tag: RSAContract.keyTag)
        log.add("private key encrypted with the P-256 key (\(encryptedKey.count) bytes, base64): \(encryptedKey.base64EncodedString())")

        try CryptoVaultKeychainDataStoreV2().save(encryptedKey, account: RSAContract.keyAccount)
        log.add("encrypted private key saved in the Keychain, account \(RSAContract.keyAccount)")

        let stored = try CryptoVaultKeychainDataStoreV2().load(account: RSAContract.keyAccount)
        log.add("encrypted private key loaded from the Keychain, same as saved: \(stored == encryptedKey), base64: \(stored?.base64EncodedString() ?? "nil")")

        let loadedP256PublicKey = try CryptoVaultP256V2().publicKey(tag: RSAContract.keyTag)
        log.add("P-256 public key loaded, same as created: \(loadedP256PublicKey == p256PublicKey)")

        let decrypted = try CryptoVaultP256V2().decrypt(stored ?? Data(), tag: RSAContract.keyTag)
        log.add("decrypted private key (base64): \(decrypted.base64EncodedString()), same as created: \(decrypted == key.privateKey)")

        let loadedPublicKey = try CryptoVaultRSAV2().publicKey(privateKey: decrypted)
        log.add("public key from the decrypted private key (base64): \(loadedPublicKey.base64EncodedString()), same as created: \(loadedPublicKey == key.publicKey)")

        let opened = try CryptoVaultRSAV2().decrypt(encrypted, privateKey: decrypted)
        log.add("text decrypted with the loaded private key: \(opened.text), same as plaintext: \(opened == RSAContract.plaintext)")

        try CryptoVaultRSAV2.verify(signature, for: RSAContract.plaintext, publicKey: loadedPublicKey)
        log.add("signature verified with the loaded public key")
        return log.text
    }
}
