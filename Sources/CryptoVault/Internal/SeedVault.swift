//
//  SeedVault.swift
//  CryptoVault
//

import Foundation

/// Keeps one Ed25519 seed wrapped at rest. The production implementation is
/// `KeychainSeedVault`, scoped by its service name. The tests use an in-memory
/// vault with the same wrapping.
protocol SeedVault: Sendable {
    /// The stored record, or `nil` when there is none.
    func record() throws -> StoredKeyRecord?

    /// Wraps `seed` and stores it with its public key. Never overwrites.
    ///
    /// - Throws: `keyAlreadyExists`, `hardwareUnavailable` (when
    ///   `requireHardware` and there is no Secure Enclave) or `storageFailed`.
    func create(
        seed: Data,
        publicKey: Data,
        requireHardware: Bool
    ) throws -> StoredKeyRecord

    /// Unwraps the seed. Throws `keyUnavailable` when the key or its wrapping
    /// key is missing, lost or invalidated.
    func seed() throws -> Data

    /// Removes the record and the wrapping key. A missing key is not an error.
    func remove() throws
}
