//
//  RSAKeyVault.swift
//  CryptoVault
//

import Foundation

/// Keeps one RSA private key wrapped at rest. The production implementation is
/// `KeychainRSAKeyVault`, scoped by a service and a purpose. The tests use an
/// in-memory vault with the same wrapping.
protocol RSAKeyVault: Sendable {
    /// The stored record, or `nil` when there is none.
    func record() throws -> StoredRSAKeyRecord?

    /// Wraps the PKCS#1 private key and stores it with its public key. Never
    /// overwrites.
    ///
    /// - Throws: `keyAlreadyExists`, `hardwareUnavailable` (when
    ///   `requireHardware` or a user authentication level needs the Secure
    ///   Enclave and there is none) or `storageFailed`.
    func create(
        privateKey: Data,
        publicKey: Data,
        requireHardware: Bool,
        authentication: CryptoVaultUserAuthentication
    ) throws -> StoredRSAKeyRecord

    /// Unwraps the PKCS#1 private key. Throws `keyUnavailable` when the key or
    /// its wrapping key is missing, lost or invalidated, and
    /// `userAuthenticationFailed` when the user cancelled or failed.
    func privateKey() throws -> Data

    /// Removes the record and the wrapping key. A missing key is not an error.
    func remove() throws
}
