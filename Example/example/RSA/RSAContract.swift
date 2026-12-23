//
//  RSAContract.swift
//  example
//
//  This app's own choices for the RSA demo. CryptoVault does not know them.
//

import Foundation

enum RSAContract {
    /// The tag of the P-256 key in the Keychain.
    static let keyTag = "com.example.rsa.p256"

    /// The Keychain service that owns this app's items.
    static let keyService = "com.example.rsa"

    /// The Keychain account that holds the encrypted RSA private key.
    static let keyAccount = "rsa.key"

    /// The text the demo encrypts and signs.
    static let plaintext = Data("P4ssw0rd!".utf8)
}
