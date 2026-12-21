//
//  RSAUnwrappingKey.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// Creates one RSA key and unwraps with it. Wrapping with the public key is the
/// other half: any party calls `RSAKeyWrapper`.
///
/// ## What the library does (the flow)
///
/// - **Key storage.** The Secure Enclave cannot hold an RSA key. The library
///   creates the key in software, encrypts the private key with a P-256 key
///   and keeps only the wrapped bytes in the Keychain (this device only,
///   unlocked only, never synced). The P-256 key lives in the Secure Enclave,
///   or is a non-extractable software key where there is none, and the key
///   reports `KeyProtection.hardwareWrapped` or `.software`. The private key
///   is plain bytes in app memory for the length of one `unwrap` call.
/// - **Key generation.** The key is 3072 bits. Under
///   `RSAModulusPolicy.allow2048Fallback` it is 2048 bits when a 3072-bit key
///   cannot be made, and never smaller. The real size is reported.
/// - **Unwrapping.** OAEP with SHA-256, MGF1 with SHA-256 and an empty label.
///   The wrapped key must be as long as the modulus, and the unwrapped key must
///   be 32 bytes.
/// - **One error.** A wrong length, bad padding, a wrong unwrapped length and
///   a key made for another public key all throw `decryptionFailed`, so a
///   caller cannot tell which check failed.
/// - **No overwrite.** A key is never replaced. Replacing one means deleting it
///   first.
/// - **One job.** This key only unwraps. `RSASigner` keeps its own key in its
///   own slot, and one RSA key never does both jobs.
///
/// ## What your app decides (the contract)
///
/// Everything in `RSAKeyConfiguration`: the service name, whether to refuse a
/// software fallback, whether each use asks the user, the modulus policy and
/// the public key encoding. The key ID, how the public key reaches the party
/// that wraps, the payload layout, the `aad` for `AESGCMCipher`, rotation and
/// throttling of repeated failures. One service holds one key. To rotate, create
/// a key with another service.
///
/// `generateKey` takes up to a few seconds on a phone. Call it once, before the
/// first use, and off the thread that draws the interface.
///
/// ## Key loss
///
/// A reinstall, a restore, a device change, a lost Secure Enclave key or a
/// change of enrolled biometrics under `.biometryCurrentSet` makes the private
/// key unrecoverable. `unwrap` then throws `CryptoVaultError.keyUnavailable`.
/// Delete the key, create a new one and give its public key to the party that
/// wraps again. Keep no data whose only copy is encrypted to this key.
///
/// Swift cannot zero `Data` or a `SecKey` reliably, so the private key bytes
/// are cleared on a best-effort basis.
public struct RSAUnwrappingKey: Sendable {
    private let configuration: ResolvedRSAKeyConfiguration
    private let vault: any RSAKeyVault

    /// Creates a handle backed by the Keychain and the Secure Enclave.
    ///
    /// - Throws: `CryptoVaultError.invalidConfiguration` for an empty or
    ///   oversized service name.
    public init(configuration: RSAKeyConfiguration) throws {
        let resolved = try ResolvedRSAKeyConfiguration(configuration)
        self.configuration = resolved
        self.vault = KeychainRSAKeyVault(service: resolved.service, purpose: .unwrapping)
    }

    init(configuration: RSAKeyConfiguration, vault: any RSAKeyVault) throws {
        self.configuration = try ResolvedRSAKeyConfiguration(configuration)
        self.vault = vault
    }

    /// Creates the key for this service.
    ///
    /// Run it once, before the first use, and give the returned public key,
    /// size and protection level to the party that wraps.
    ///
    /// - Returns: The public key in `RSAKeyConfiguration.publicKeyEncoding`,
    ///   the real modulus size and the protection level.
    /// - Throws: `keyAlreadyExists` if this service already has an unwrapping
    ///   key, `hardwareUnavailable` if `requireHardware` or a user
    ///   authentication level needs the Secure Enclave and there is none, or
    ///   `storageFailed`.
    public func generateKey() throws -> RSAKeyInfo {
        let record = try RSASuite.provision(into: vault, configuration: configuration)
        return try RSASuite.info(for: record, encoding: configuration.publicKeyEncoding)
    }

    /// Reads the public facts of the key without unwrapping the private key.
    ///
    /// - Returns: The key facts, or `nil` if there is no key.
    public func keyInfo() throws -> RSAKeyInfo? {
        guard let record = try vault.record() else { return nil }
        return try RSASuite.info(for: record, encoding: configuration.publicKeyEncoding)
    }

    /// Unwraps a key made by `RSAKeyWrapper.wrap` for this key's public key.
    ///
    /// Use the result only to open the data it protects. Do not act on any
    /// content before `AESGCMCipher.decrypt` has verified the tag.
    ///
    /// - Parameter wrapped: The wrapped key, as long as the modulus.
    /// - Returns: The 256-bit key.
    /// - Throws: `decryptionFailed` for every failure caused by the input,
    ///   `keyUnavailable` when there is no key or it is lost, and
    ///   `userAuthenticationFailed` when the user cancelled or failed the
    ///   prompt. The key is intact in that case: ask again.
    public func unwrap(_ wrapped: Data) throws -> SymmetricKey {
        // Re-base the indices so a Data slice behaves like a fresh Data.
        let wrapped = Data(wrapped)

        guard let record = try vault.record(),
              let publicKey = RSAKeyCodec.publicKey(from: record.publicKey, encoding: .pkcs1)
        else {
            throw CryptoVaultError.keyUnavailable
        }
        guard wrapped.count == publicKey.modulusByteCount else {
            throw CryptoVaultError.decryptionFailed
        }

        let key = try RSASuite.loadPrivateKey(from: vault, record: record)
        guard var secret = RSASuite.unwrap(
            wrapped, with: key, modulusByteCount: publicKey.modulusByteCount
        ) else {
            throw CryptoVaultError.decryptionFailed
        }
        defer { secret.resetBytes(in: 0..<secret.count) }
        return SymmetricKey(data: secret)
    }

    /// Deletes the key and its wrapping key. Deleting a key that does not
    /// exist is not an error. A key created afterwards is a new key: give its
    /// public key to the party that wraps again.
    public func deleteKey() throws {
        try vault.remove()
    }
}
