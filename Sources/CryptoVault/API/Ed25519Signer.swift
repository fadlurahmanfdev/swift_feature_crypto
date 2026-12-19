//
//  Ed25519Signer.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// Creates Ed25519 signing keys and signs with them. This is the sender
/// (signer) side only. The recipient verifies on the server.
///
/// **Where the key lives.** The Secure Enclave cannot hold an Ed25519 key, so
/// the signer keeps only a *wrapped* seed: the 32-byte seed is encrypted by a
/// Secure Enclave P-256 key and only the wrapped bytes are stored in the
/// Keychain (this device only, unlocked only, never synced). The seed exists
/// as plain bytes in app memory for the duration of one `sign` call, then is
/// dropped. On a device without a Secure Enclave the wrapping key is a
/// non-extractable software key, and `KeyProtection.software` is reported.
///
/// **What it does for you.**
/// - The seed comes from a secure random source, and the public key is derived
///   from it. A public key is never passed into the signing call.
/// - No nonce or randomness is ever supplied by the caller. CryptoKit may add
///   its own randomness (hedged signing), so the same message can give
///   different, equally valid signatures. Never use signature bytes as a
///   message ID or a deduplication key: use the challenge or message ID.
/// - Every signature is verified with the strict profile (length, scalar below
///   the group order, no small-order or non-canonical points) before it is
///   returned.
/// - A key is never overwritten. Replacing one means deleting it first.
///
/// **What it does not do.** It signs the bytes you pass, unchanged. It does
/// not build a message, add a label, a key ID or a timestamp, or wrap the
/// signature in a payload: that layout is your contract with the recipient,
/// and it also gives the replay protection, ordering and authorization that a
/// signature alone does not. It does not wipe memory: Swift cannot zero
/// `Data` reliably, so the seed is cleared best-effort.
///
/// **Key loss.** A reinstall, a restore, a device change or a lost Secure
/// Enclave key makes the private key unrecoverable. `sign` then throws
/// `CryptoVaultError.keyUnavailable`: create a new key and register its public
/// key with the recipient again.
public struct Ed25519Signer: Sendable {
    /// The largest message `sign` accepts, in bytes. Ed25519 signs the whole
    /// message in one call. Sign a digest of large data instead of the data.
    public static let maximumMessageByteCount = 1_048_576

    private let configuration: ResolvedEd25519Configuration
    private let vault: any SeedVault

    /// Creates a signer backed by the Keychain and the Secure Enclave.
    ///
    /// - Parameter configuration: Options. The defaults are fine for most apps.
    /// - Throws: `CryptoVaultError.invalidConfiguration` for an empty or
    ///   oversized service name.
    public init(configuration: Ed25519Configuration = Ed25519Configuration()) throws {
        let resolved = try ResolvedEd25519Configuration(configuration)
        self.configuration = resolved
        self.vault = KeychainSeedVault(service: resolved.service)
    }

    init(configuration: Ed25519Configuration, vault: any SeedVault) throws {
        self.configuration = try ResolvedEd25519Configuration(configuration)
        self.vault = vault
    }

    /// Creates a new signing key.
    ///
    /// Run it once per key, before the first use, and register the returned
    /// public key and protection level with the recipient.
    ///
    /// - Parameter keyID: The ID of the new key. It names the key in this
    ///   signer's storage. Use one key ID per key and per purpose.
    /// - Returns: The public key and the protection level.
    /// - Throws: `keyAlreadyExists` if the ID is taken, `hardwareUnavailable`
    ///   if `requireHardware` is set and there is no Secure Enclave, or
    ///   `storageFailed`.
    public func generateKey(keyID: UInt32) throws -> Ed25519KeyInfo {
        guard try vault.record(for: keyID) == nil else {
            throw CryptoVaultError.keyAlreadyExists
        }

        let privateKey = Curve25519.Signing.PrivateKey()
        var seed = privateKey.rawRepresentation
        defer { seed.resetBytes(in: 0..<seed.count) }

        let publicKey = privateKey.publicKey.rawRepresentation
        let record = try vault.create(
            seed: seed,
            publicKey: publicKey,
            keyID: keyID,
            requireHardware: configuration.requireHardware
        )
        return Ed25519KeyInfo(keyID: keyID, publicKey: publicKey, protection: record.protection)
    }

    /// Reads the public facts of a key without unwrapping the seed.
    ///
    /// - Parameter keyID: The key ID.
    /// - Returns: The key facts, or `nil` if there is no such key.
    public func keyInfo(keyID: UInt32) throws -> Ed25519KeyInfo? {
        guard let record = try vault.record(for: keyID) else { return nil }
        return Ed25519KeyInfo(keyID: keyID, publicKey: record.publicKey, protection: record.protection)
    }

    /// Signs a message.
    ///
    /// Pass the exact bytes the recipient will verify. They are signed
    /// unchanged. Never sign a parsed or re-encoded form.
    ///
    /// - Parameters:
    ///   - message: The bytes to sign, at most `maximumMessageByteCount`.
    ///   - keyID: The key that signs.
    /// - Returns: The raw 64-byte Ed25519 signature.
    /// - Throws: `messageTooLarge`, `keyUnavailable` (no key, or the key is
    ///   lost or invalidated) or `signingFailed`.
    public func sign(_ message: Data, keyID: UInt32) throws -> Data {
        guard message.count <= Self.maximumMessageByteCount else {
            throw CryptoVaultError.messageTooLarge
        }
        guard let record = try vault.record(for: keyID) else {
            throw CryptoVaultError.keyUnavailable
        }

        var seed = try vault.seed(for: keyID)
        defer { seed.resetBytes(in: 0..<seed.count) }

        guard seed.count == 32,
              let privateKey = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed),
              privateKey.publicKey.rawRepresentation == record.publicKey
        else {
            throw CryptoVaultError.keyUnavailable
        }

        guard let signature = try? privateKey.signature(for: message) else {
            throw CryptoVaultError.signingFailed
        }
        guard Ed25519Verification.isValid(
            signature: signature, message: message, publicKey: record.publicKey
        ) else {
            throw CryptoVaultError.signingFailed
        }
        return signature
    }

    /// Deletes a key and its wrapping key. Deleting a key that does not exist
    /// is not an error. A key created afterwards under the same ID is a new
    /// enrollment: register its public key again.
    ///
    /// - Parameter keyID: The key ID.
    public func deleteKey(keyID: UInt32) throws {
        try vault.remove(keyID: keyID)
    }
}
