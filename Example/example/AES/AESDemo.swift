//
//  AESDemo.swift
//  example
//
//  Creates a P-256 key in the Secure Enclave with CryptoVaultECIES, then an
//  AES key in software and encrypts a password with it. It then encrypts the
//  AES key, saves it in the Keychain inside an envelope (version, key ID), loads
//  it back, checks the envelope, decrypts the AES key and
//  decrypts the password with it.
//  A second run throws keyAlreadyExists, because the P-256 key is saved.
//

import CryptoKit
import CryptoVault
import Foundation

enum AESDemo {
    static func run() throws -> String {
        let log = DemoLog("AES")

        let publicKey = try CryptoVaultECIES().generateSecureEnclaveKey(tag: AESContract.keyTag)  // throws keyAlreadyExists
        log.add("P-256 key created, public key (base64): \(publicKey.base64EncodedString())")

        let aesKey = CryptoVaultAES.generateKey()
        log.add("AES key created in software, fingerprint \(fingerprint(aesKey))")

        let password = "P4ssw0rd!"
        let encryptedText = try CryptoVaultAES.encrypt(Data(password.utf8), using: aesKey, authenticating: AESContract.aad)
        log.add("aad (\(AESContract.aad.count) bytes, base64): \(AESContract.aad.base64EncodedString())")
        log.add("\"\(password)\" encrypted with the AES key (\(encryptedText.count) bytes, base64): \(encryptedText.base64EncodedString())")

        // The account goes inside the wrapped secret, so the key is bound to its account.
        let secret = AESContract.secret(for: aesKey.withUnsafeBytes { Data($0) })
        let encryptedAesKey = try CryptoVaultECIES().encrypt(secret, tag: AESContract.keyTag)
        log.add("AES key and account encrypted with the P-256 key (\(encryptedAesKey.count) bytes, base64): \(encryptedAesKey.base64EncodedString())")

        // The envelope tells the reader which version and which key this is.
        let envelope = AESContract.envelope(wrapped: encryptedAesKey)
        try CryptoVaultKeychainManager(service: AESContract.keyService).save(envelope, account: AESContract.keyAccount)
        log.add("envelope (version \(AESContract.version), key ID \(AESContract.keyID)) saved in the Keychain, account \(AESContract.keyAccount)")

        // A missing item means the key is lost. Stop here, do not decrypt empty data.
        guard let storedEnvelope = try CryptoVaultKeychainManager(service: AESContract.keyService).load(account: AESContract.keyAccount) else {
            throw CryptoVaultError.keyUnavailable
        }
        log.add("envelope loaded from the Keychain, same as saved: \(storedEnvelope == envelope), base64: \(storedEnvelope.base64EncodedString())")

        let loaded = try CryptoVaultECIES().publicKey(tag: AESContract.keyTag)
        log.add("P-256 public key loaded, same as created: \(loaded == publicKey)")

        guard let storedKey = AESContract.wrapped(from: storedEnvelope) else { throw CryptoVaultError.keyUnavailable }
        let unwrapped = try CryptoVaultECIES().decrypt(storedKey, tag: AESContract.keyTag)
        guard let decryptedAesKey = AESContract.aesKey(from: unwrapped) else { throw CryptoVaultError.keyUnavailable }
        log.add("AES key decrypted by the Secure Enclave, account checked, same as created: \(SymmetricKey(data: decryptedAesKey) == aesKey)")

        let decryptedText = try CryptoVaultAES.decrypt(encryptedText, using: SymmetricKey(data: decryptedAesKey), authenticating: AESContract.aad)
        log.add("text decrypted with the decrypted AES key and the same aad: \(String(decoding: decryptedText, as: UTF8.self))")
        return log.text
    }
}
