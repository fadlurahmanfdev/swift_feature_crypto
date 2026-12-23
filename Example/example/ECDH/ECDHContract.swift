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

    /// HKDF info. Names the use of the derived key, then binds it to both public
    /// keys. Each public key is 65 bytes, so the parts cannot be confused.
    static func hkdfInfo(clientPublicKey: Data, serverPublicKey: Data) -> Data {
        Data("com.example.ecdh.aes-256-gcm".utf8) + clientPublicKey + serverPublicKey
    }

    /// The tag of the client's P-256 agreement key in the Keychain.
    static let keyTag = "com.example.ecdh.p256.client"
}
