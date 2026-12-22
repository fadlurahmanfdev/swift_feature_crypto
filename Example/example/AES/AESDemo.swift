//
//  AESDemo.swift
//  example
//
//  Creates a P-256 key in the Secure Enclave with CryptoVaultECIES, then an
//  AES key in software, encrypts the AES key, saves it in the Keychain and
//  loads the public key back.
//  A second run throws keyAlreadyExists, because the P-256 key is saved.
//

import CryptoKit
import CryptoVault
import Foundation

enum AESDemo {
    static func run() throws -> String {
        let log = DemoLog("AES")

        let publicKey = try CryptoVaultECIES().generateKey(tag: AESContract.keyTag)  // throws keyAlreadyExists
        log.add("P-256 key created, public key (base64): \(publicKey.base64EncodedString())")

        let key = CryptoVaultAES.generateKey()
        log.add("AES key created in software, fingerprint \(fingerprint(key))")

        let encrypted = try CryptoVaultECIES().encrypt(key.withUnsafeBytes { Data($0) }, tag: AESContract.keyTag)
        log.add("AES key encrypted with the P-256 key (\(encrypted.count) bytes, base64): \(encrypted.base64EncodedString())")

        try CryptoVaultKeychainDataStoreV2().save(encrypted, account: AESContract.keyAccount)
        log.add("encrypted AES key saved in the Keychain, account \(AESContract.keyAccount)")

        let storedKey = try CryptoVaultKeychainDataStoreV2().load(account: AESContract.keyAccount)
        log.add("encrypted AES key loaded from the Keychain, same as saved: \(storedKey == encrypted), base64: \(storedKey?.base64EncodedString() ?? "nil")")

        let loaded = try CryptoVaultECIES().publicKey(tag: AESContract.keyTag)
        log.add("P-256 public key loaded, same as created: \(loaded == publicKey)")

        let decrypted = try CryptoVaultECIES().decrypt(storedKey ?? Data(), tag: AESContract.keyTag)
        log.add("AES key decrypted by the Secure Enclave, same as created: \(SymmetricKey(data: decrypted) == key)")
        return log.text
    }
}
