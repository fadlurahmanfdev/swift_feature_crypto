//
//  Ed25519Contract.swift
//  example
//
//  This app's own choices for the Ed25519 demo. CryptoVault does not know them.
//

import Foundation

enum Ed25519Contract {
    /// The label that binds a signature to this flow. A signature made for
    /// another label does not verify here.
    static let signLabel = "com.example.ed25519.sign"

    /// The layout version, one byte inside the signed bytes.
    static let signVersion: UInt8 = 1

    /// The signed bytes: `label | version (1) | payload`. Ed25519 signs them as
    /// given. It gives no replay protection, so a real app adds a challenge or
    /// an ID.
    static func signedMessage(payload: Data) -> Data {
        Data(signLabel.utf8) + [signVersion] + payload
    }

    /// The tag of the P-256 key in the Keychain.
    static let keyTag = "com.example.ed25519.p256"

    /// The Keychain account that holds the encrypted private key.
    static let keyAccount = "ed25519.key"
}
