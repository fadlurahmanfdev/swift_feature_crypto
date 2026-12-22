//
//  HPKEDemo.swift
//  example
//
//  Creates the recipient's HPKE key pair in memory, seals to its public key and
//  opens with its private key.
//

import CryptoVault
import Foundation

@available(iOS 17.0, macOS 14.0, *)
enum HPKEDemo {
    static func run() throws -> String {
        let log = DemoLog("HPKE")

        // The recipient key pair lives in memory only.
        let recipient = CryptoVaultHPKEV2().generateKeyPair()
        log.add("recipient private key (\(recipient.privateKey.count) bytes, base64): \(recipient.privateKey.base64EncodedString())")
        log.add("recipient public key (\(recipient.publicKey.count) bytes, base64): \(recipient.publicKey.base64EncodedString())")

        let sealed = try CryptoVaultHPKEV2.seal(
            HPKEContract.plaintext, to: recipient.publicKey, info: HPKEContract.info, aad: HPKEContract.aad
        )
        log.add("sealed (\(sealed.count) bytes, base64): \(sealed.base64EncodedString())")
        log.addParts([
            ("enc (ephemeral public key)", sealed.prefix(32)),
            ("ciphertext", sealed.dropFirst(32).dropLast(16)),
            ("tag", sealed.suffix(16)),
        ].map { ($0.0, Data($0.1)) })

        let opened = try CryptoVaultHPKEV2().open(
            sealed, privateKey: recipient.privateKey, info: HPKEContract.info, aad: HPKEContract.aad
        )
        log.add("opened: \(opened.text), same as plaintext: \(opened == HPKEContract.plaintext)")
        return log.text
    }
}
