//
//  ECIESDemo.swift
//  example
//
//  Encrypts an example secret to a P-256 public key and decrypts it, once with
//  a software key pair in memory and once with a key in the Secure Enclave.
//  A second Secure Enclave run finds the key and uses it again.
//

import CryptoVault
import Foundation

enum ECIESDemo {
    private static let secret = Data("P4ssw0rd!".utf8)

    static func runSoftware() throws -> String {
        let log = DemoLog("ECIES")
        let ecies = CryptoVaultECIES()

        let pair = ecies.generateKeyPair()
        log.add("software P-256 key pair created in memory")

        let encrypted = try CryptoVaultECIES.encrypt(secret, publicKey: pair.publicKey)
        log.add("encrypted to the public key (\(encrypted.count) bytes, base64): \(encrypted.base64EncodedString())")

        let decrypted = try ecies.decrypt(encrypted, privateKey: pair.privateKey)
        log.add("decrypted with the private key, same secret: \(decrypted == secret)")
        return log.text
    }

    static func runSecureEnclave() throws -> String {
        let log = DemoLog("ECIES")
        let ecies = CryptoVaultECIES()

        if try ecies.publicKey(tag: ECIESContract.keyTag) == nil {
            _ = try ecies.generateSecureEnclaveKey(tag: ECIESContract.keyTag)
            log.add("P-256 key created in the Secure Enclave with tag \(ECIESContract.keyTag)")
        } else {
            log.add("P-256 key found by tag \(ECIESContract.keyTag)")
        }

        let encrypted = try ecies.encrypt(secret, tag: ECIESContract.keyTag)
        log.add("encrypted to the enclave key (\(encrypted.count) bytes, base64): \(encrypted.base64EncodedString())")

        let decrypted = try ecies.decrypt(encrypted, tag: ECIESContract.keyTag)
        log.add("decrypted inside the Secure Enclave, same secret: \(decrypted == secret)")
        return log.text
    }
}
