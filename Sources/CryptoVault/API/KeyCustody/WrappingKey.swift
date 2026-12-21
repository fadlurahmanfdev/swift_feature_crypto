//
//  WrappingKey.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// Creates one P-256 wrapping key and unwraps with it. Wrapping with the public
/// key is the other half: any party calls `KeyWrapper`.
///
/// The Secure Enclave holds P-256 keys only. An AES key cannot live there, so
/// the enclave holds this key and your AES key is wrapped by it. This type does
/// those two things and nothing else. It does not generate your AES key, and it
/// does not save the wrapped bytes: call `AESGCMCipher.generateKey()` and a
/// `SecureDataStore` such as `KeychainDataStore` yourself, in the order your
/// app wants.
///
/// ## What the library does (the flow)
///
/// - **Key storage.** The key is created inside the Secure Enclave and never
///   leaves it. Where there is none, it is a non-extractable software key in
///   the Keychain and the key reports `KeyProtection.software`. Either way the
///   Keychain item stays on this device, readable while the device is unlocked,
///   and never syncs.
/// - **Wrapping.** `wrap` uses the key's own public key, which needs no
///   enclave and no user. The algorithm and the output are those of
///   `KeyWrapper`.
/// - **Unwrapping.** `unwrap` runs inside the Secure Enclave for a hardware key
///   and applies the `UserAuthentication` level.
/// - **No overwrite.** A key is never replaced. Replacing one means deleting it
///   first.
///
/// ## What your app decides (the contract)
///
/// `requireHardware` and `userAuthentication`, in `WrappingKeyConfiguration`.
/// The AES key, where the wrapped bytes go, their layout, a version, a key ID,
/// rotation, and what to do after `keyUnavailable`.
///
/// One `WrappingKey` holds one key, named by the service. To keep several keys,
/// or to rotate, create one per service.
///
/// ## Key loss
///
/// A reinstall, a restore, a device change, a lost Secure Enclave key or a
/// change of enrolled biometrics under `.biometryCurrentSet` makes the key
/// unrecoverable. `unwrap` then throws `CryptoVaultError.keyUnavailable` and
/// every secret it wrapped is gone. Keep no data whose only copy is encrypted
/// under such a secret.
///
/// After `unwrap` the secret is plain bytes in app memory. The Secure Enclave
/// protects it at rest, not while it is in use. Swift cannot zero `Data` or
/// `SymmetricKey` reliably, so use the secret and drop it.
public struct WrappingKey: Sendable {
    private let configuration: ResolvedWrappingKeyConfiguration
    private let vault: any WrappingKeyVault

    /// Creates a wrapping key handle backed by the Keychain and the Secure
    /// Enclave.
    ///
    /// - Throws: `CryptoVaultError.invalidConfiguration` for an empty or
    ///   oversized service name.
    public init(configuration: WrappingKeyConfiguration) throws {
        let resolved = try ResolvedWrappingKeyConfiguration(configuration)
        self.configuration = resolved
        self.vault = KeychainWrappingKeyVault(
            service: resolved.service, name: KeychainWrappingKeyVault.wrappingKeyName
        )
    }

    init(configuration: WrappingKeyConfiguration, vault: any WrappingKeyVault) throws {
        self.configuration = try ResolvedWrappingKeyConfiguration(configuration)
        self.vault = vault
    }

    /// Creates the key for this service.
    ///
    /// - Returns: The public key and the protection level.
    /// - Throws: `keyAlreadyExists` if this service already has a key,
    ///   `hardwareUnavailable` if `requireHardware` or a user authentication
    ///   level needs the Secure Enclave and there is none, or `storageFailed`.
    public func generateKey() throws -> WrappingKeyInfo {
        guard try vault.info() == nil else {
            throw CryptoVaultError.keyAlreadyExists
        }
        return try vault.create(
            requireHardware: configuration.requireHardware,
            authentication: configuration.userAuthentication
        )
    }

    /// Reads the public facts of the key. Needs no enclave and no user.
    ///
    /// - Returns: The key facts, or `nil` if there is no key.
    public func keyInfo() throws -> WrappingKeyInfo? {
        try vault.info()
    }

    /// Wraps `secret` with this key's public key.
    ///
    /// - Throws: `wrappingFailed` for every failure, including a missing key.
    public func wrap(_ secret: Data) throws -> Data {
        do {
            return try vault.wrap(secret)
        } catch {
            throw CryptoVaultError.wrappingFailed
        }
    }

    /// Wraps a symmetric key, for example the AES key from
    /// `AESGCMCipher.generateKey()`.
    public func wrap(_ key: SymmetricKey) throws -> Data {
        var bytes = key.withUnsafeBytes { Data($0) }
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        return try wrap(bytes)
    }

    /// Unwraps a value made by `wrap` or by `KeyWrapper` for this key's public
    /// key.
    ///
    /// - Throws: `keyUnavailable` when the key is missing or lost, or the bytes
    ///   are not a value this key wrapped (one case, no detail, so a lost key
    ///   and a changed byte look the same), and `userAuthenticationFailed` when
    ///   the user cancelled or failed the prompt. The key is intact in that
    ///   case.
    public func unwrap(_ wrapped: Data) throws -> Data {
        try vault.unwrap(Data(wrapped))
    }

    /// Unwraps a symmetric key. The size is whatever was wrapped, and
    /// `AESGCMCipher` rejects a key that is not 256 bits.
    public func unwrapSymmetricKey(_ wrapped: Data) throws -> SymmetricKey {
        var bytes = try unwrap(wrapped)
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        return SymmetricKey(data: bytes)
    }

    /// Deletes the key. Deleting a key that does not exist is not an error.
    /// Every secret it wrapped is unrecoverable afterwards.
    public func deleteKey() throws {
        try vault.remove()
    }
}
