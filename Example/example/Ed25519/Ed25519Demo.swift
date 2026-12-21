//
//  Ed25519Demo.swift
//  example
//
//  The Ed25519 example flow. It returns the log text for the result sheet.
//  The labels, layouts and limits are this app's contract, see
//  Ed25519Contract.swift and Shared/SignedMessage.swift.
//

import CryptoKit
import CryptoVault
import Foundation

enum Ed25519Demo {
    /// Sign with the library, then verify with the public key.
    static func signAndVerify() throws -> String {
        let log = DemoLog("Ed25519")
        let signer = try Ed25519Signer(configuration: Ed25519Configuration(
            service: Ed25519Contract.loginService,
            maximumMessageByteCount: Ed25519Contract.loginMaximumMessageByteCount
        ))
        let info = try signer.keyInfo() ?? signer.generateKey()
        log.add("key protection: \(info.protection)")
        log.add("public key: \(info.publicKey.base64EncodedString())")

        let message = LoginSignedMessage.build(
            keyID: Ed25519Contract.loginKeyID,
            identifier: Ed25519Contract.demoIdentifier,
            challenge: Ed25519Contract.demoChallenge,
            timestamp: Date()
        )
        log.add("message: \(message.count) bytes (label, key ID, identifier, challenge, timestamp)")

        let signature = try signer.sign(message)
        log.add("signature: \(signature.count) bytes, checked by the library before it returned")

        // A real verifier gets the public key from its registry, not from the message.
        try Ed25519Verifier.verify(signature, for: message, publicKey: info.publicKey)
        log.add("verify: accepted")
        return log.text
    }
}
