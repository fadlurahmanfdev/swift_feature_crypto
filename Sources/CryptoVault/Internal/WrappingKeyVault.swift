//
//  WrappingKeyVault.swift
//  CryptoVault
//

import Foundation

/// Keeps one P-256 wrapping key and wraps and unwraps with it. The production
/// implementation is `KeychainWrappingKeyVault`. The tests use an in-memory
/// vault. `CryptoVaultECIES`, `KeychainSeedVault` and `KeychainECDSAKeyStore` all
/// use it, so the hardware-or-software choice exists once.
protocol WrappingKeyVault: Sendable {
    /// The facts of the stored key, or `nil` when there is none.
    func info() throws -> CryptoVaultECIESInfo?

    /// Creates the key, replacing a leftover of an earlier failure. The caller
    /// checks that no key should be kept first.
    ///
    /// - Throws: `hardwareUnavailable` when `requireHardware` or a user
    ///   authentication level needs the Secure Enclave and there is none, or
    ///   `storageFailed`.
    func create(requireHardware: Bool, authentication: CryptoVaultUserAuthentication) throws -> CryptoVaultECIESInfo

    /// Wraps with the public key. Needs no enclave and no user.
    func wrap(_ secret: Data) throws -> Data

    /// Unwraps inside the enclave for a hardware key. Throws `keyUnavailable`
    /// when the key is missing, lost or invalidated, and
    /// `userAuthenticationFailed` when the user cancelled or failed.
    func unwrap(_ wrapped: Data) throws -> Data

    /// A missing key is not an error.
    func remove() throws
}
