//
//  ECDSADemo.swift
//  example
//
//  Creates a P-256 key in the Secure Enclave with CryptoVaultECDSAV2, loads it
//  by its tag, signs an example password and verifies the signature with the
//  public key.
//  A second run throws keyAlreadyExists, because the key is saved.
//

import CryptoVault
import Foundation

enum ECDSADemo {
    private enum DemoError: Error {
        case missingKey
    }

    static func run() throws -> String {
        let log = DemoLog("ECDSA")

        let publicKey = try CryptoVaultECDSAV2().generateKey(tag: ECDSAContract.keyTag)  // throws keyAlreadyExists
        log.add("P-256 key created, public key (base64): \(publicKey.base64EncodedString())")

        guard let loaded = try CryptoVaultECDSAV2().publicKey(tag: ECDSAContract.keyTag) else {
            throw DemoError.missingKey
        }
        log.add("P-256 key loaded by tag \(ECDSAContract.keyTag), same public key: \(loaded == publicKey)")

        let password = Data("P4ssw0rd!".utf8)
        let signature = try CryptoVaultECDSAV2().sign(password, tag: ECDSAContract.keyTag)
        log.add("signature of \"P4ssw0rd!\" (\(signature.count) bytes, DER, base64): \(signature.base64EncodedString())")

        try CryptoVaultECDSAV2.verify(signature, for: password, publicKey: loaded)
        log.add("signature verified with the public key")
        return log.text
    }
}
