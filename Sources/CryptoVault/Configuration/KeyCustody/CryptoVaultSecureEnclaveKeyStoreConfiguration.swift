//
//  CryptoVaultSecureEnclaveKeyStoreConfiguration.swift
//  CryptoVault
//

import Foundation

/// Options for `CryptoVaultSecureEnclaveKeyStore`. Your app supplies every value, because
/// each one is policy the algorithm does not need. There are no defaults.
public struct CryptoVaultSecureEnclaveKeyStoreConfiguration: Sendable, Equatable {
    /// Names the Secure Enclave key and the Keychain items that hold the
    /// encrypted secrets. It must not be empty and must not exceed 128 bytes.
    public let service: String

    /// When `true`, saving fails with `CryptoVaultError.hardwareUnavailable` on
    /// a device without a Secure Enclave. When `false`, the key falls back to a
    /// non-extractable software key and reports `CryptoVaultKeyProtection.software`.
    public let requireHardware: Bool

    /// Whether loading needs the user. Any level other than `.none` needs the
    /// Secure Enclave.
    public let userAuthentication: CryptoVaultUserAuthentication

    /// When the encrypted items can be read.
    public let accessibility: CryptoVaultDataAccessibility

    public init(
        service: String,
        requireHardware: Bool,
        userAuthentication: CryptoVaultUserAuthentication,
        accessibility: CryptoVaultDataAccessibility
    ) {
        self.service = service
        self.requireHardware = requireHardware
        self.userAuthentication = userAuthentication
        self.accessibility = accessibility
    }
}
