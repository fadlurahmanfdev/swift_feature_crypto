//
//  Ed25519Contract.swift
//  example
//
//  This app's own choices for the Ed25519 demo. CryptoVault does not know them.
//

enum Ed25519Contract {
    /// The tag of the P-256 key in the Keychain.
    static let keyTag = "com.example.ed25519.p256"

    /// The Keychain service that owns this app's items.
    static let keyService = "com.example.ed25519"

    /// The Keychain account that holds the encrypted private key.
    static let keyAccount = "ed25519.key"
}
