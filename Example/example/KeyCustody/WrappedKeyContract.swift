//
//  WrappedKeyContract.swift
//  example
//
//  This file is the example app's own flow and contract for keeping an AES key
//  safe on the device. CryptoVault does not know any of it.
//
//  The Secure Enclave holds P-256 keys only, so an AES key cannot live there.
//  The library gives this app four separate building blocks:
//    - WrappingKey: a P-256 key in the enclave that wraps and unwraps.
//    - AESGCMCipher.generateKey(): the AES key.
//    - KeychainDataStore: a place for bytes.
//    - KeyWrapper: wrapping to a public key, for any party.
//  The library does not chain them. The order, the account names, the stored
//  layout, the policy and the rotation below are this app's flow. Another app
//  can order them differently, retry differently or store somewhere else.
//

import CryptoKit
import CryptoVault
import Foundation

// MARK: - Decisions this app made

enum WrappedKeyContract {
    /// Names the wrapping key in the Keychain. One service, one wrapping key.
    static let wrappingService = "com.example.aes-wrapping-key"

    /// Names the Keychain items that hold the wrapped AES keys.
    static let storeService = "com.example.aes-key-store"

    /// Whether this app refuses a device without a Secure Enclave. This flow
    /// is the enclave demo, so it refuses: the Simulator throws and stops.
    static let requireHardware = true

    /// Whether unwrapping asks the user. `.none` keeps the demo free of prompts.
    /// A real app that guards a high-value key would use `.userPresence`, and
    /// then needs a device with a Secure Enclave.
    static let userAuthentication = UserAuthentication.none

    /// The key is readable only while the device is unlocked.
    static let accessibility = DataAccessibility.whenUnlockedThisDeviceOnly

    /// Layout version of the stored value.
    static let version: UInt8 = 0x01

    /// The key ID this app gives its first AES key. A rotation saves a new key
    /// under a new ID first, then deletes the old one, so a crash in between
    /// never leaves the app without a key.
    static let firstKeyID: UInt32 = 1

    /// The label of the data this key protects.
    static let dataLabel = "example/v1/wrapped-aes"

    /// Messages one AES key may seal. Nonces are random, so this stays well
    /// below 2^32. The library cannot count messages, this app does.
    static let messageLimitPerKey: UInt64 = 1 << 30

    /// One account per key ID for the wrapped AES key, and one for the sealed data.
    static func account(keyID: UInt32) -> String {
        "aes.key.\(keyID)"
    }

    static func payloadAccount(keyID: UInt32) -> String {
        "aes.payload.\(keyID)"
    }
}

// MARK: - Stored value

/// What the example app saves per key:
///
///     | version (1) | keyID (4) | wrapped key (ephemeral key 65 + ciphertext 32 + tag 16) |
///
/// The library returns the wrapped bytes. The version and the key ID are this
/// app's. The wrapping algorithm takes no context, so the key ID is checked
/// when the value is read, and the account name carries the same ID.
struct StoredAESKey {
    private static let headerByteCount = 1 + 4

    let keyID: UInt32
    let wrapped: Data

    var encoded: Data {
        var data = Data([WrappedKeyContract.version])
        withUnsafeBytes(of: keyID.bigEndian) { data.append(contentsOf: $0) }
        data.append(wrapped)
        return data
    }

    init(keyID: UInt32, wrapped: Data) {
        self.keyID = keyID
        self.wrapped = wrapped
    }

    /// Returns `nil` for anything that is not a value this app wrote for `expectedKeyID`.
    init?(encoded: Data, expectedKeyID: UInt32) {
        let data = Data(encoded)
        guard data.count > Self.headerByteCount,
              data[0] == WrappedKeyContract.version,
              data[1..<5].reduce(UInt32(0), { ($0 << 8) | UInt32($1) }) == expectedKeyID
        else {
            return nil
        }
        self.keyID = expectedKeyID
        self.wrapped = Data(data[Self.headerByteCount...])
    }
}

// MARK: - The flow

/// The example app's flow for an AES key at rest. It is an app type on
/// purpose: CryptoVault never generates, wraps and saves in one call. The
/// demo runs the steps in order, this type keeps the wrapped key and the
/// sealed data in the Keychain.
struct AESKeyVaultFlow {
    let wrappingKey: WrappingKey
    let store: any SecureDataStore

    /// Saves the wrapped AES key and the sealed data. The plain AES key is
    /// never stored.
    func save(keyID: UInt32, wrappedKey: Data, payload: Data) throws {
        try store.save(StoredAESKey(keyID: keyID, wrapped: wrappedKey).encoded, account: WrappedKeyContract.account(keyID: keyID))
        try store.save(payload, account: WrappedKeyContract.payloadAccount(keyID: keyID))
    }

    /// Reads both back. A missing item or a value this app did not write ends
    /// as `keyUnavailable`.
    func load(keyID: UInt32) throws -> (wrappedKey: Data, payload: Data) {
        guard let value = try store.load(account: WrappedKeyContract.account(keyID: keyID)),
              let stored = StoredAESKey(encoded: value, expectedKeyID: keyID),
              let payload = try store.load(account: WrappedKeyContract.payloadAccount(keyID: keyID))
        else {
            throw CryptoVaultError.keyUnavailable
        }
        return (stored.wrapped, payload)
    }

    /// Removes the saved items and the wrapping key. Every key the wrapping
    /// key wrapped is unrecoverable afterwards.
    func reset(keyID: UInt32) {
        try? store.delete(account: WrappedKeyContract.account(keyID: keyID))
        try? store.delete(account: WrappedKeyContract.payloadAccount(keyID: keyID))
        try? wrappingKey.deleteKey()
    }
}
