//
//  AESContract.swift
//  example
//
//  This app's own choices for the AES demo. CryptoVault does not know them.
//

enum AESContract {
    /// The tag of the P-256 key in the Keychain.
    static let keyTag = "com.example.aes.p256"

    /// The Keychain account that holds the encrypted AES key.
    static let keyAccount = "aes.key"
}
