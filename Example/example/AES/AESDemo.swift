//
//  AESDemo.swift
//  example
//
//  The AES-GCM example flows. Each one returns the log text for the result
//  sheet. The label, key ID and envelope are this app's contract, see
//  AESContract.swift and Shared/DemoEnvelope.swift.
//

import CryptoKit
import CryptoVault
import Foundation

enum AESDemo {
    private enum DemoError: Error {
        case shouldHaveFailed
    }

    /// Encrypt and decrypt with the same key and the same context.
    static func happy() throws -> String {
        let log = DemoLog("AES")
        let envelope = DemoEnvelope(label: AESContract.demoLabel)
        let key = AESGCMCipher.generateKey()
        let bytes = key.withUnsafeBytes { Data($0) }
        log.add("base64 aes key encoded: \(bytes.base64EncodedString())")
        let context = Data("demo-record-1".utf8)
        let plaintext = Data("P4ssw0rd".utf8)

        log.add("key: \(key.bitCount) bits, made by the library")
        log.add("aad: version 1, key ID 1, label \(AESContract.demoLabel), context demo-record-1")

        let payload = try envelope.seal(plaintext, using: key, keyID: 1, context: context)

        log.add("payload: \(payload.count) bytes = header 5 + nonce 12 + ciphertext \(plaintext.count) + tag 16")
        log.add("nonce: \(payload.subdata(in: 5..<17).hex)")

        let opened = try envelope.open(payload, using: key, expectedKeyID: 1, context: context)
        log.add("opened: \(String(data: opened, encoding: .utf8) ?? "?")")
        return log.text
    }

    /// Seal with one key, open with another. The open must fail.
    static func wrongKey() throws -> String {
        let log = DemoLog("AES")
        let envelope = DemoEnvelope(label: AESContract.demoLabel)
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
}
