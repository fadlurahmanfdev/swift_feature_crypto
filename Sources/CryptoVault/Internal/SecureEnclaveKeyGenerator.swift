//
//  SecureEnclaveKeyGenerator.swift
//  CryptoVault
//

import Foundation

/// Creates a P-256 key inside the Secure Enclave and saves it in the Keychain
/// under a tag.
enum SecureEnclaveKeyGenerator {
    /// - Returns: The public key, 65 bytes, SEC 1 uncompressed.
    /// - Throws: `invalidConfiguration` for an empty tag, `keyAlreadyExists`,
    ///   `hardwareUnavailable`.
    static func generate(tag: String) throws -> Data {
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
}
