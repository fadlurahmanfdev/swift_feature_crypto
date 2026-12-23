//
//  ECDSADemo.swift
//  example
//
//  Signs an example payload with CryptoVaultECDSA and verifies it, once with a
//  software key pair in memory and once with a key in the Secure Enclave.
//  A second Secure Enclave run finds the key and signs with it again.
//

import CryptoVault
import Foundation

enum ECDSADemo {
    private static let body = "transfer 10 to account 42"

    static func runSoftware() throws -> String {
        let log = DemoLog("ECDSA")
        let ecdsa = CryptoVaultECDSA()

        let pair = ecdsa.generateKeyPair()
        log.add("software P-256 key pair created in memory")
        log.add("public key (base64): \(pair.publicKey.base64EncodedString())")

        let payload = ECDSAContract.payload(body: body, messageID: UUID(), date: Date())
        let signature = try ecdsa.sign(payload, privateKey: pair.privateKey)
        try verify(signature, for: payload, publicKey: pair.publicKey, log: log)
        return log.text
    }

    static func runSecureEnclave() throws -> String {
        let log = DemoLog("ECDSA")
        let ecdsa = CryptoVaultECDSA()

        let publicKey: Data
        if let saved = try ecdsa.publicKey(tag: ECDSAContract.keyTag) {
            publicKey = saved
            log.add("P-256 key loaded by tag \(ECDSAContract.keyTag)")
        } else {
            publicKey = try ecdsa.generateSecureEnclaveKey(tag: ECDSAContract.keyTag)
            log.add("P-256 key created in the Secure Enclave with tag \(ECDSAContract.keyTag)")
        }
        log.add("public key (base64): \(publicKey.base64EncodedString())")

        let payload = ECDSAContract.payload(body: body, messageID: UUID(), date: Date())
        let signature = try ecdsa.sign(payload, tag: ECDSAContract.keyTag)
        try verify(signature, for: payload, publicKey: publicKey, log: log)
        return log.text
    }

    private static func verify(_ signature: Data, for payload: Data, publicKey: Data, log: DemoLog) throws {
        log.add("signature of \"\(payload.text)\" (\(signature.count) bytes, DER, base64): \(signature.base64EncodedString())")
        try CryptoVaultECDSA.verify(signature, for: payload, publicKey: publicKey)
        log.add("signature verified with the public key")
    }
}
