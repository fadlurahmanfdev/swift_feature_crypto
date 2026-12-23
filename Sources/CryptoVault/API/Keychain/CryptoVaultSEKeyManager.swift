//
//  CryptoVaultSEKeyManager.swift
//  CryptoVault
//

import Foundation

/// Answers questions about the Secure Enclave and the keys named by a tag.
///
/// ## What the library does (the flow)
///
/// Reports whether this device has a Secure Enclave and whether a P-256 key is
/// saved under a tag. It reads no private key, so it never asks for the user.
///
/// ## What your app decides (the contract)
///
/// The tag, and what to do on a device without a Secure Enclave.
public struct CryptoVaultSEKeyManager: Sendable {
    public init() {}

    /// `true` when this device has a Secure Enclave.
    public func isSecureEnclaveAvailable() -> Bool {
        SecKeyWrapping.isHardwareAvailable
    }

    /// `true` when a key is saved under `tag`. Keys of every scheme share one
    /// set of tags, so the answer does not say which scheme created it.
    ///
    /// - Throws: `invalidConfiguration` for an empty tag, `storageFailed`.
    public func containsKey(tag: String) throws -> Bool {
        try SecureEnclaveKeyGenerator.contains(tag: tag)
    }
}
