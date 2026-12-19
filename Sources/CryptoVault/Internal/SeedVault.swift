//
//  SeedVault.swift
//  CryptoVault
//

import Foundation

/// Keeps Ed25519 seeds wrapped at rest. The production implementation is
/// `KeychainSeedVault`. The tests use an in-memory vault with the same
/// wrapping.
protocol SeedVault: Sendable {
    /// The stored record for a key ID, or `nil` when there is none.
    func record(for keyID: UInt32) throws -> StoredKeyRecord?

    /// Wraps `seed` and stores it with its public key. Never overwrites.
    ///
    /// - Throws: `keyAlreadyExists`, `hardwareUnavailable` (when
    ///   `requireHardware` and there is no Secure Enclave) or `storageFailed`.
    func create(
        seed: Data,
        publicKey: Data,
        keyID: UInt32,
        requireHardware: Bool
    ) throws -> StoredKeyRecord

    /// Unwraps the seed. Throws `keyUnavailable` when the key or its wrapping
    /// key is missing, lost or invalidated.
    func seed(for keyID: UInt32) throws -> Data

    /// Removes the record and the wrapping key. A missing key is not an error.
    func remove(keyID: UInt32) throws
}
