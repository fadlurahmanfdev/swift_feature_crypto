//
//  AESContract.swift
//  example
//
//  This app's own choices for the AES demo. CryptoVault does not know them.
//

import Foundation

enum AESContract {
    /// The tag of the P-256 key in the Keychain.
    static let keyTag = "com.example.aes.p256"

    /// The Keychain service that owns this app's items.
    static let keyService = "com.example.aes"

    /// The Keychain account that holds the encrypted AES key.
    static let keyAccount = "aes.key"

    /// The flow label, with a version. A different flow uses a different label.
    static let label = "com.example.aes/v1/password"

    /// The layout version of the saved envelope. Change it when the layout changes.
    static let version: UInt8 = 1

    /// The ID of the AES key. A new key gets a new ID, so old and new can be told apart.
    static let keyID: UInt32 = 1

    private static var header: Data {
        Data([version]) + withUnsafeBytes(of: keyID.bigEndian) { Data($0) }
    }

    /// The aad of the password: the flow label, the account of the AES key and
    /// the key ID. Authenticated, not encrypted. Each text field has a 4-byte
    /// length in front, so two fields cannot run together. Both sides build the
    /// same bytes.
    static let aad: Data = field(label) + field(keyAccount) + withUnsafeBytes(of: keyID.bigEndian) { Data($0) }

    private static func field(_ text: String) -> Data {
        let bytes = Data(text.utf8)
        return withUnsafeBytes(of: UInt32(bytes.count).bigEndian) { Data($0) } + bytes
    }

    /// What the P-256 key wraps: the account, then the AES key. ECIES takes no
    /// context bytes, so the account goes inside the secret, where the wrap
    /// authenticates it. A blob copied to another account then fails the check.
    static func secret(for aesKey: Data) -> Data {
        field(keyAccount) + aesKey
    }

    /// The AES key inside an unwrapped secret, or `nil` if it was saved for
    /// another account.
    static func aesKey(from secret: Data) -> Data? {
        let prefix = field(keyAccount)
        guard secret.starts(with: prefix) else { return nil }
        return Data(secret.dropFirst(prefix.count))
    }

    /// The saved form: `version (1) | key ID (4) | wrapped key`.
    static func envelope(wrapped: Data) -> Data {
        header + wrapped
    }

    /// The wrapped key inside an envelope, or `nil` for another version or key ID.
    static func wrapped(from envelope: Data) -> Data? {
        guard envelope.count > header.count, envelope.starts(with: header) else { return nil }
        return Data(envelope.dropFirst(header.count))
    }
}
