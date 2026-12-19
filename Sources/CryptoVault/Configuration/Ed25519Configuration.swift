//
//  Ed25519Configuration.swift
//  CryptoVault
//

import Foundation

/// Options for `Ed25519Signer`.
public struct Ed25519Configuration: Sendable, Equatable {
    /// The Keychain service name used when none is given.
    public static let defaultService = "com.cryptovault.ed25519"

    /// The Keychain service that namespaces the key items of this signer.
    /// Use a different service to keep key sets apart. It must not be empty.
    public let service: String

    /// When `true`, creating a key fails with
    /// `CryptoVaultError.hardwareUnavailable` on a device without a Secure
    /// Enclave. When `false` (the default), the signer falls back to a
    /// software wrapping key and reports `KeyProtection.software`.
    public let requireHardware: Bool

    /// - Parameters:
    ///   - service: The Keychain service name.
    ///   - requireHardware: Whether to refuse a software fallback.
    public init(
        service: String = Ed25519Configuration.defaultService,
        requireHardware: Bool = false
    ) {
        self.service = service
        self.requireHardware = requireHardware
    }
}
