//
//  CryptoVaultECDHConfiguration.swift
//  CryptoVault
//

import Foundation

/// Options for `CryptoVaultECDH`. Your app supplies every value. The library
/// only stores and enforces them, and has no default for any of them.
public struct CryptoVaultECDHConfiguration: Sendable, Equatable {
    /// The name of the key this type holds, and the Keychain service that
    /// keeps its items. One service holds one key. To hold more than one key,
    /// or to rotate, create a key with another service. It must not be empty
    /// and must not exceed 128 bytes. A key of another scheme can share one
    /// service name.
    public let service: String

    /// When `true`, creating a key fails with
    /// `CryptoVaultError.hardwareUnavailable` on a device without a Secure
    /// Enclave. When `false`, the key falls back to a software key wrapped by
    /// a non-extractable key and reports `CryptoVaultKeyProtection.software`.
    public let requireHardware: Bool

    /// The form of the public key that `generateKey()` and `keyInfo()` return.
    /// Every party of your app uses the same one.
    public let publicKeyEncoding: CryptoVaultECDHPublicKeyEncoding

    public init(service: String, requireHardware: Bool, publicKeyEncoding: CryptoVaultECDHPublicKeyEncoding) {
        self.service = service
        self.requireHardware = requireHardware
        self.publicKeyEncoding = publicKeyEncoding
    }
}
