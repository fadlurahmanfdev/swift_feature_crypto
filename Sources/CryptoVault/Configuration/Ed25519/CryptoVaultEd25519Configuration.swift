//
//  CryptoVaultEd25519Configuration.swift
//  CryptoVault
//

import Foundation

/// Options for `CryptoVaultEd25519`. Your app supplies every value. The library
/// only stores and enforces them.
public struct CryptoVaultEd25519Configuration: Sendable, Equatable {
    /// The Keychain service name used when none is given.
    public static let defaultService = "com.cryptovault.ed25519"

    /// The largest message `sign` accepts when none is given: 1 MiB.
    public static let defaultMaximumMessageByteCount = 1_048_576

    /// The name of the key this value holds, and the Keychain service that
    /// keeps its items. One service holds one key. To hold more than one key,
    /// or to rotate, create one with another service. It must not be
    /// empty and must not exceed 128 bytes.
    public let service: String

    /// When `true`, creating a key fails with
    /// `CryptoVaultError.hardwareUnavailable` on a device without a Secure
    /// Enclave. When `false` (the default), the library falls back to a
    /// software wrapping key and reports `CryptoVaultKeyProtection.software`.
    public let requireHardware: Bool

    /// The largest message `sign` accepts, in bytes. Ed25519 signs the whole
    /// message in one call, so a limit has to exist. The right number depends
    /// on your app. Sign a digest of large data instead of the data. It must
    /// be at least 1.
    public let maximumMessageByteCount: Int

    /// - Parameters:
    ///   - service: The Keychain service name, which also names the key.
    ///   - requireHardware: Whether to refuse a software fallback.
    ///   - maximumMessageByteCount: The largest message `sign` accepts.
    public init(
        service: String = CryptoVaultEd25519Configuration.defaultService,
        requireHardware: Bool = false,
        maximumMessageByteCount: Int = CryptoVaultEd25519Configuration.defaultMaximumMessageByteCount
    ) {
        self.service = service
        self.requireHardware = requireHardware
        self.maximumMessageByteCount = maximumMessageByteCount
    }
}
