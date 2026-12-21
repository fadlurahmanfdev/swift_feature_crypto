//
//  Demos.swift
//  example
//
//  The example flows. Each one returns the log text for the result sheet.
//  The labels, layouts and limits are this app's contract, see AppContract.swift
//  and ECDHContract.swift.
//

import CryptoKit
import CryptoVault
import Foundation

enum Demos {
    private enum DemoError: Error {
        case shouldHaveFailed
    }

    /// Encrypt and decrypt with the same key and the same context.
    static func aesHappy() throws -> String {
        let log = DemoLog("AES")
        let envelope = DemoEnvelope(label: AppContract.demoAESLabel)
        let key = AESGCMCipher.generateKey()
        let bytes = key.withUnsafeBytes { Data($0) }
        log.add("base64 aes key encoded: \(bytes.base64EncodedString())")
        let context = Data("demo-record-1".utf8)
        let plaintext = Data("P4ssw0rd".utf8)

        log.add("key: \(key.bitCount) bits, made by the library")
        log.add("aad: version 1, key ID 1, label \(AppContract.demoAESLabel), context demo-record-1")

        let payload = try envelope.seal(plaintext, using: key, keyID: 1, context: context)

        log.add("payload: \(payload.count) bytes = header 5 + nonce 12 + ciphertext \(plaintext.count) + tag 16")
        log.add("nonce: \(payload.subdata(in: 5..<17).hex)")

        let opened = try envelope.open(payload, using: key, expectedKeyID: 1, context: context)
        log.add("opened: \(String(data: opened, encoding: .utf8) ?? "?")")
        return log.text
    }

    /// Seal with one key, open with another. The open must fail.
    static func aesWrongKey() throws -> String {
        let log = DemoLog("AES")
        let envelope = DemoEnvelope(label: AppContract.demoAESLabel)
        let keyA = AESGCMCipher.generateKey()
        let keyB = AESGCMCipher.generateKey()
        let context = Data("demo-record-1".utf8)

        let payload = try envelope.seal(Data("P4ssw0rd".utf8), using: keyA, keyID: 1, context: context)
        log.add("sealed with key A (\(fingerprint(keyA))): \(payload.count) bytes")
        log.add("opening with key B (\(fingerprint(keyB)))")

        do {
            _ = try envelope.open(payload, using: keyB, expectedKeyID: 1, context: context)
            throw DemoError.shouldHaveFailed
        } catch let error as CryptoVaultError {
            log.add("rejected: \(error). No plaintext was returned, and the error does not say why.")
        }
        return log.text
    }

    /// Sign with the library, then verify with the public key.
    static func ed25519SignVerify() throws -> String {
        let log = DemoLog("Ed25519")
        let signer = try Ed25519Signer(configuration: Ed25519Configuration(
            service: AppContract.loginService,
            maximumMessageByteCount: AppContract.loginMaximumMessageByteCount
        ))
        let info = try signer.keyInfo() ?? signer.generateKey()
        log.add("key protection: \(info.protection)")
        log.add("public key: \(info.publicKey.base64EncodedString())")

        let message = LoginSignedMessage.build(
            keyID: AppContract.loginKeyID,
            identifier: AppContract.demoIdentifier,
            challenge: AppContract.demoChallenge,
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

    /// Enroll a key, log in with it, and swap roles. Each step is logged.
    static func ecdsaSignVerify() throws -> String {
        try ECDSADemo.signAndVerify()
    }

    /// Changed bytes, another key, wrong encodings, the twin and a replay.
    static func ecdsaRejected() throws -> String {
        try ECDSADemo.rejectedSignatures()
    }

    /// One party with an ephemeral pair, the other with a one-time pair.
    static func ecdh() throws -> String {
        try ECDHDemo.run()
    }

    /// Seal to a one-time public key, then open with the matching key pair.
    @available(iOS 17.0, macOS 14.0, *)
    static func hpke() throws -> String {
        try HPKEDemo.run(replay: false)
    }

    /// The same flow, then the same payload again. The second one must fail.
    @available(iOS 17.0, macOS 14.0, *)
    static func hpkeReplay() throws -> String {
        try HPKEDemo.run(replay: true)
    }
}
