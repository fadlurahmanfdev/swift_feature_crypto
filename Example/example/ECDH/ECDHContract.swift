//
//  ECDHContract.swift
//  example
//
//  This app's own choices for the ECDH demo. CryptoVault does not know them.
//

import Foundation

enum ECDHContract {
    /// HKDF salt. Fixed, not secret, the same on both sides.
    static let hkdfSalt = Data("com.example.ecdh.salt".utf8)

    /// HKDF info. Names the use of the derived key, here the AES-256 key.
    static let hkdfInfo = Data("com.example.ecdh.aes-256-gcm".utf8)

    /// The tag of the client's P-256 agreement key in the Keychain.
    static let keyTag = "com.example.ecdh.p256.client"
}
