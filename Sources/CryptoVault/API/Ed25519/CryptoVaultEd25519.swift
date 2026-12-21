//
//  Ed25519Signer.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// Creates one Ed25519 signing key and signs with it. Checking a signature is
/// the other half of the scheme: any party calls `Ed25519Verifier`.
///
/// ## What the library does (the flow)
///
/// - **Key storage.** The Secure Enclave cannot hold an Ed25519 key. The
///   signer encrypts the 32-byte seed with a Secure Enclave P-256 key and
///   keeps only the wrapped bytes in the Keychain (this device only, unlocked
///   only, never synced). The seed exists as plain bytes in app memory for one
///   `sign` call, then is dropped. Where there is no Secure Enclave, the
///   wrapping key is a non-extractable software key and the signer reports
///   `KeyProtection.software`.
/// - **Key generation.** The seed comes from a secure random source and the
///   public key is derived from it. A public key is never passed into the
///   signing call.
/// - **Signing.** The signer signs the bytes you pass, unchanged. You never
///   supply a nonce. CryptoKit may add its own randomness, so the same message
///   can give different, equally valid signatures. Do not use signature bytes
///   as a message ID or a deduplication key.
/// - **Own check.** Every signature is verified with the strict profile (length,
///   scalar below the group order, no small-order or non-canonical points)
///   before it is returned.
/// - **No overwrite.** A key is never replaced. Replacing one means deleting it
///   first.
///
/// ## What your app decides (the contract)
///
/// The library does not read, build or wrap the message. Your app decides:
/// the layout of the signed bytes, the label per flow, the key ID (if there is
/// one, and how wide it is), the payload that carries the signature, the
/// freshness window, the replay rule, and the size limit. The limit is set in
/// `Ed25519Configuration`. The library enforces it and does not choose it.
///
/// One signer holds one key, named by `Ed25519Configuration.service`. To keep
/// several keys, or to rotate, create a signer for each service.
///
/// ## Key loss
///
/// A reinstall, a restore, a device change or a lost Secure Enclave key makes
/// the private key unrecoverable. `sign` then throws
/// `CryptoVaultError.keyUnavailable`. Delete the key, create a new one and
/// register its public key with the party that verifies again.
///
/// Swift cannot zero `Data` reliably, so the seed is cleared on a best-effort
/// basis.
public struct Ed25519Signer: Sendable {
    private let configuration: ResolvedEd25519Configuration
    private let vault: any SeedVault

    /// Creates a signer backed by the Keychain and the Secure Enclave.
    ///
    /// - Parameter configuration: Options. The defaults are fine for most apps.
    /// - Throws: `CryptoVaultError.invalidConfiguration` for an empty or
    ///   oversized service name, or a size limit below 1.
    public init(configuration: Ed25519Configuration = Ed25519Configuration()) throws {
        let resolved = try ResolvedEd25519Configuration(configuration)
        self.configuration = resolved
        self.vault = KeychainSeedVault(service: resolved.service)
    }

    init(configuration: Ed25519Configuration, vault: any SeedVault) throws {
        self.configuration = try ResolvedEd25519Configuration(configuration)
        self.vault = vault
    }

    /// Creates the signing key for this signer's service.
    ///
    /// Run it once, before the first use, and register the returned public key
    /// and protection level with the party that verifies.
    ///
    /// - Returns: The public key and the protection level.
    /// - Throws: `keyAlreadyExists` if this service already has a key,
    ///   `hardwareUnavailable` if `requireHardware` is set and there is no
    ///   Secure Enclave, or `storageFailed`.
    public func generateKey() throws -> Ed25519KeyInfo {
        guard try vault.record() == nil else {
            throw CryptoVaultError.keyAlreadyExists
        }

        let privateKey = Curve25519.Signing.PrivateKey()
        var seed = privateKey.rawRepresentation
        defer { seed.resetBytes(in: 0..<seed.count) }

        let publicKey = privateKey.publicKey.rawRepresentation
        let record = try vault.create(
            seed: seed,
            publicKey: publicKey,
            requireHardware: configuration.requireHardware
        )
        return Ed25519KeyInfo(publicKey: publicKey, protection: record.protection)
    }

    /// Reads the public facts of the key without unwrapping the seed.
    ///
    /// - Returns: The key facts, or `nil` if there is no key.
    public func keyInfo() throws -> Ed25519KeyInfo? {
        guard let record = try vault.record() else { return nil }
        return Ed25519KeyInfo(publicKey: record.publicKey, protection: record.protection)
    }

    /// Signs a message.
    ///
    /// Pass the exact bytes the verifying party will check. They are signed
    /// unchanged. Never sign a parsed or re-encoded form.
    ///
    /// - Parameter message: The bytes to sign, at most
    ///   `Ed25519Configuration.maximumMessageByteCount`.
    /// - Returns: The raw 64-byte Ed25519 signature.
    /// - Throws: `messageTooLarge`, `keyUnavailable` (no key, or the key is
    ///   lost or invalidated) or `signingFailed`.
    public func sign(_ message: Data) throws -> Data {
        guard message.count <= configuration.maximumMessageByteCount else {
            throw CryptoVaultError.messageTooLarge
        }
        guard let record = try vault.record() else {
            throw CryptoVaultError.keyUnavailable
        }

        var seed = try vault.seed()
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

    /// Deletes the key and its wrapping key. Deleting a key that does not
    /// exist is not an error. A key created afterwards is a new enrollment:
    /// register its public key again.
    public func deleteKey() throws {
        try vault.remove()
    }
}
