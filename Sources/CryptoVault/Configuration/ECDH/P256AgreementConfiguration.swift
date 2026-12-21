//
//  P256AgreementConfiguration.swift
//  CryptoVault
//

import Foundation

/// Options for `P256AgreementKey`. Your app supplies every value. The library
/// only stores and enforces them, and has no default for any of them.
public struct P256AgreementConfiguration: Sendable, Equatable {
    /// The name of the key this type holds, and the Keychain service that
    /// keeps its items. One service holds one key. To hold more than one key,
    /// or to rotate, create a key with another service. It must not be empty
    /// and must not exceed 128 bytes. A key of another scheme can share one
    /// service name.
    public let service: String

    /// When `true`, creating a key fails with
    /// `CryptoVaultError.hardwareUnavailable` on a device without a Secure
    /// Enclave. When `false`, the key falls back to a software key wrapped by
    /// a non-extractable key and reports `KeyProtection.software`.
    public let requireHardware: Bool

    /// The form of the public key that `generateKey()` and `keyInfo()` return.
    /// Every party of your app uses the same one.
    public let publicKeyEncoding: P256PublicKeyEncoding

    public init(service: String, requireHardware: Bool, publicKeyEncoding: P256PublicKeyEncoding) {
        self.service = service
        self.requireHardware = requireHardware
        self.publicKeyEncoding = publicKeyEncoding
    }
}
