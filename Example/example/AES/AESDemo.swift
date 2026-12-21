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
    /// The software flow: the key is a variable. Encrypt and decrypt with the
    /// same key and the same context.
    static func software() throws -> String {
        let log = DemoLog("AES")
        let envelope = DemoEnvelope(label: AESContract.demoLabel)
        let key = AESGCMCipher.generateKey()
        let keyID = AESContract.demoKeyID
        let bytes = key.withUnsafeBytes { Data($0) }
        log.add("base64 aes key encoded: \(bytes.base64EncodedString())")
        let context = Data("demo-record-1".utf8)
        let plaintext = Data("P4ssw0rd".utf8)

        log.add("key: \(key.bitCount) bits, made by the library")
        log.add("aad: version \(DemoEnvelope.version), key ID \(keyID), label \(AESContract.demoLabel), context demo-record-1")

        let payload = try envelope.seal(plaintext, using: key, keyID: keyID, context: context)

        let nonceByteCount = 12, tagByteCount = 16
        let nonceEnd = 5 + nonceByteCount
        let tagStart = payload.count - tagByteCount
        log.add("payload: \(payload.count) bytes = header 5 + nonce \(nonceByteCount) + ciphertext \(tagStart - nonceEnd) + tag \(tagByteCount)")
        log.add("payload hex: \(payload.hex)")
        log.add("  version (1): \(payload.subdata(in: 0..<1).hex)")
        log.add("  key ID (4): \(payload.subdata(in: 1..<5).hex), the key ID \(keyID) in this payload")
        log.add("  nonce (\(nonceByteCount)): \(payload.subdata(in: 5..<nonceEnd).hex)")
        log.add("  ciphertext (\(tagStart - nonceEnd)): \(payload.subdata(in: nonceEnd..<tagStart).hex)")
        log.add("  tag (\(tagByteCount)): \(payload.subdata(in: tagStart..<payload.count).hex)")

        let opened = try envelope.open(payload, using: key, expectedKeyID: keyID, context: context)
        log.add("opened: \(String(data: opened, encoding: .utf8) ?? "?")")
        return log.text
    }
}
