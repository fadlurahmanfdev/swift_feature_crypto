//
//  AESDemo.swift
//  example
//
//  The AES-GCM software flow: the key is a variable. The label, key ID and
//  envelope are this app's contract, see AESContract.swift and
//  Shared/DemoEnvelope.swift.
//

import CryptoKit
import CryptoVault
import Foundation

enum AESDemo {
    static func software() throws -> String {
        let log = DemoLog("AES")
        let envelope = DemoEnvelope(label: AESContract.demoLabel)
        let keyID = AESContract.demoKeyID
        let context = Data("demo-record-1".utf8)
        let plaintext = Data("P4ssw0rd".utf8)

        let key = AESGCMCipher.generateKey()
        log.add("AES key (base64): \(key.withUnsafeBytes { Data($0) }.base64EncodedString())")
        log.add("plain text: \(plaintext.text)")

        let payload = try envelope.seal(plaintext, using: key, keyID: keyID, context: context)
        envelope.describe(payload, keyID: keyID, context: context, in: log)

        let opened = try envelope.open(payload, using: key, expectedKeyID: keyID, context: context)
        log.add("decrypted: \(opened.text)")
        return log.text
    }
}
