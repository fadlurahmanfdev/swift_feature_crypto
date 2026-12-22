//
//  CryptoVaultP256V2.swift
//  CryptoVault
//

import Foundation

/// Creates P-256 keys inside the Secure Enclave. Each key is named by a tag
/// that your app chooses and keeps, because the tag is the only way to find the
/// key again.
public struct CryptoVaultP256V2: Sendable {
    public init() {}

    /// Creates the key in the Secure Enclave and saves it in the Keychain.
    ///
    /// - Parameter tag: The name of the key. It must not be empty.
    /// - Returns: The public key, 65 bytes, SEC 1 uncompressed.
    /// - Throws: `invalidConfiguration` for an empty tag, `keyAlreadyExists`
    ///   if a key has this tag, `hardwareUnavailable` if there is no Secure
    ///   Enclave.
    public func generateKey(tag: String) throws -> Data {
        guard !tag.isEmpty else { throw CryptoVaultError.invalidConfiguration }
        let tag = Data(tag.utf8)
        guard try SecKeyWrapping.loadKey(tag: tag) == nil else {
            throw CryptoVaultError.keyAlreadyExists
        }
        guard SecKeyWrapping.isHardwareAvailable else {
            throw CryptoVaultError.hardwareUnavailable
        }
        let key = try SecKeyWrapping.makeKey(tag: tag, hardware: true)
        return try SecKeyWrapping.info(of: key).publicKey
    }

    /// Encrypts `secret` with the public key of the key saved under `tag`. It
    /// needs no Secure Enclave access and no user.
    ///
    /// - Returns: `ephemeral public key (65) | ciphertext (n) | tag (16)`.
    /// - Throws: `keyUnavailable` if no key has this tag, `storageFailed`.
    public func encrypt(_ secret: Data, tag: String) throws -> Data {
        guard let key = try SecKeyWrapping.loadKey(tag: Data(tag.utf8)) else {
            throw CryptoVaultError.keyUnavailable
        }
        return try SecKeyWrapping.wrap(secret, with: key)
    }

    /// Reads the public key of the key saved under `tag`. It needs no Secure
    /// Enclave access and no user.
    ///
    /// - Returns: The public key, or `nil` if no key has this tag.
    public func publicKey(tag: String) throws -> Data? {
        try SecKeyWrapping.loadKey(tag: Data(tag.utf8)).map { try SecKeyWrapping.info(of: $0).publicKey }
    }

    /// Decrypts `encrypted` with the private key saved under `tag`. This runs
    /// inside the Secure Enclave. The private key never leaves it.
    ///
    /// - Throws: `keyUnavailable` if no key has this tag or the bytes do not
    ///   open, `userAuthenticationFailed`.
    public func decrypt(_ encrypted: Data, tag: String) throws -> Data {
        guard let key = try SecKeyWrapping.loadKey(tag: Data(tag.utf8)) else {
            throw CryptoVaultError.keyUnavailable
        }
        return try SecKeyWrapping.unwrap(encrypted, with: key)
    }
}
