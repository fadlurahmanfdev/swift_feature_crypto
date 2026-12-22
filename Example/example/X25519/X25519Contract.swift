//
//  X25519Contract.swift
//  example
//
//  This app's own choices for the X25519 demo. CryptoVault does not know them.
//

import Foundation

enum X25519Contract {
    /// HKDF salt. Fixed, not secret, the same on both sides.
    static let hkdfSalt = Data("com.example.x25519.salt".utf8)

    /// HKDF info. Names the use of the derived key, here the AES-256 key.
    static let hkdfInfo = Data("com.example.x25519.aes-256-gcm".utf8)
}
