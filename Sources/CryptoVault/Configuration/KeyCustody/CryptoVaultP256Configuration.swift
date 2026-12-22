//
//  CryptoVaultP256Configuration.swift
//  CryptoVault
//

import Foundation

/// Options for `CryptoVaultP256`. Your app supplies every value, because each one
/// is policy the algorithm does not need. There are no defaults.
public struct CryptoVaultP256Configuration: Sendable, Equatable {
    /// The name of the key this `CryptoVaultP256` holds, and the Keychain service
    /// that finds it. One service holds one key. To hold more than one key, or
    /// to rotate, create a `CryptoVaultP256` with another service. It must not be
    /// empty and must not exceed 128 bytes.
    public let service: String

    /// When `true`, creating a key fails with
    /// `CryptoVaultError.hardwareUnavailable` on a device without a Secure
    /// Enclave. When `false`, the key falls back to a non-extractable software
    /// key and reports `CryptoVaultKeyProtection.software`.
    public let requireHardware: Bool

    /// Whether unwrapping needs the user. Any level other than `.none` needs
    /// the Secure Enclave: on a device without one, creating the key fails with
    /// `CryptoVaultError.hardwareUnavailable`, whatever `requireHardware` says.
    public let userAuthentication: CryptoVaultUserAuthentication

    public init(service: String, requireHardware: Bool, userAuthentication: CryptoVaultUserAuthentication) {
        self.service = service
        self.requireHardware = requireHardware
        self.userAuthentication = userAuthentication
    }
}
