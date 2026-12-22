//
//  HPKEContract.swift
//  example
//
//  This app's own choices for the HPKE demo. CryptoVault does not know them.
//

import Foundation

enum HPKEContract {
    /// The context bytes of this flow.
    static let info = Data("example/v1/hpke-demo".utf8)

    /// The authenticated data of this flow. A real app puts per-message values
    /// here, such as a challenge and an identifier, to get replay protection.
    static let aad = Data("record-1".utf8)

    /// The text the demo seals.
    static let plaintext = Data("P4ssw0rd!".utf8)
}
