//
//  SecureEnclaveKeyGenerator.swift
//  CryptoVault
//

import Foundation

/// Creates a P-256 key inside the Secure Enclave and saves it in the Keychain
/// under a tag.
enum SecureEnclaveKeyGenerator {
    /// `true` when a P-256 key is saved under `tag`. It reads no private key, so
    /// it needs no user.
    ///
    /// - Throws: `invalidConfiguration` for an empty tag, `storageFailed`.
    static func contains(tag: String) throws -> Bool {
        guard !tag.isEmpty else { throw CryptoVaultError.invalidConfiguration }
        return try SecKeyWrapping.loadKey(tag: Data(tag.utf8)) != nil
    }

    /// - Returns: The public key, 65 bytes, SEC 1 uncompressed.
    /// - Throws: `invalidConfiguration` for an empty tag, `keyAlreadyExists`,
    ///   `hardwareUnavailable`.
    static func generate(tag: String, authentication: CryptoVaultUserAuthentication) throws -> Data {
        guard try !contains(tag: tag) else { throw CryptoVaultError.keyAlreadyExists }
        guard SecKeyWrapping.isHardwareAvailable else {
            throw CryptoVaultError.hardwareUnavailable
        }
        let key = try SecKeyWrapping.makeKey(tag: Data(tag.utf8), hardware: true, authentication: authentication)
        return try SecKeyWrapping.info(of: key).publicKey
    }
}
