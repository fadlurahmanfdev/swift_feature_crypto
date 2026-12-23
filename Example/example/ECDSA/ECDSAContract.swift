//
//  ECDSAContract.swift
//  example
//
//  This app's own choices for the ECDSA demo. CryptoVault does not know them.
//

import Foundation

enum ECDSAContract {
    /// The tag of the P-256 signing key in the Keychain.
    static let keyTag = "com.example.ecdsa.p256"

    /// The bytes to sign, one field per line: label, message ID, Unix time in
    /// seconds, body. The body is last, so it cannot pass for another field.
    static func payload(body: String, messageID: UUID, date: Date) -> Data {
        Data("com.example.ecdsa.v1.transfer\n\(messageID.uuidString)\n\(Int(date.timeIntervalSince1970))\n\(body)".utf8)
    }
}
