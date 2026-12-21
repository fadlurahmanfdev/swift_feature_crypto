//
//  ECDSASigner.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// Creates one ECDSA P-256 signing key and signs with it. Checking a signature
/// is the other half of the scheme: any party calls `ECDSAVerifier`.
///
/// ## What the library does (the flow)
///
/// - **Key storage.** The Secure Enclave holds P-256 keys, so the key is
///   created inside it and never leaves the chip. Only an opaque blob that
///   works on this device is kept in the Keychain (this device only, unlocked
///   only, never synced). Where there is no Secure Enclave, the key is a
///   software key wrapped by a non-extractable key, and the signer reports
///   `KeyProtection.software`. A hardware key reports `KeyProtection.hardware`.
/// - **Key generation.** The key comes from a secure random source and the
///   public key is derived from it. A public key is never passed into the
///   signing call.
/// - **Signing.** The signer signs the bytes you pass, unchanged, with
///   P-256 and SHA-256. The message is hashed once, inside the signing call.
///   You never supply a nonce. The same message gives different, equally
///   valid signatures. Do not use signature bytes as a message ID or a
///   deduplication key.
/// - **Twin policy.** Under `ECDSATwinPolicy.requireLowS` the signer returns
///   the signature with the lower `s`. Under `acceptBoth` it returns what the
///   key produced.
/// - **Own check.** Every signature is verified with the same profile as
///   `ECDSAVerifier` (length or strict DER, `r` and `s` in range, twin policy,
///   public key) before it is returned.
/// - **No overwrite.** A key is never replaced. Replacing one means deleting it
///   first.
///
/// ## What your app decides (the contract)
///
/// The library does not read, build or wrap the message. Your app decides:
/// the layout of the signed bytes, the label per flow, the key ID (if there is
/// one, and how wide it is), the payload that carries the signature, the
/// freshness window, the replay rule, whether a software key is acceptable,
/// and whether to ask the user before each use. The encodings, the twin
/// policy, `requireHardware` and the size limit are set in
/// `ECDSAConfiguration`. The library enforces them and chooses none of them.
///
/// One signer holds one key, named by `ECDSAConfiguration.service`. To keep
/// several keys, or to rotate, create a signer for each service.
///
/// ## Key loss
///
/// A reinstall, a restore, a device change or a lost Secure Enclave key makes
/// the private key unrecoverable. `sign` then throws
/// `CryptoVaultError.keyUnavailable`. Delete the key, create a new one and
/// register its public key with the party that verifies again.
///
/// Swift cannot zero `Data` or `SymmetricKey` reliably, so the scalar of a
/// software key is cleared on a best-effort basis.
public struct ECDSASigner: Sendable {
    private let configuration: ResolvedECDSAConfiguration
    private let store: any ECDSAKeyStore

    /// Creates a signer backed by the Keychain and the Secure Enclave.
    ///
    /// - Parameter configuration: Options. Your app supplies every value.
    /// - Throws: `CryptoVaultError.invalidConfiguration` for an empty or
    ///   oversized service name, or a size limit below 1.
    public init(configuration: ECDSAConfiguration) throws {
        let resolved = try ResolvedECDSAConfiguration(configuration)
        self.configuration = resolved
        self.store = KeychainECDSAKeyStore(service: resolved.service)
    }

    init(configuration: ECDSAConfiguration, store: any ECDSAKeyStore) throws {
        self.configuration = try ResolvedECDSAConfiguration(configuration)
        self.store = store
    }

    /// Creates the signing key for this signer's service.
    ///
    /// Run it once, before the first use, and register the returned public key
    /// and protection level with the party that verifies.
    ///
    /// - Returns: The public key in `ECDSAFormat.publicKey` and the protection
    ///   level.
    /// - Throws: `keyAlreadyExists` if this service already has a key,
    ///   `hardwareUnavailable` if `requireHardware` is set and there is no
    ///   Secure Enclave, or `storageFailed`.
    public func generateKey() throws -> ECDSAKeyInfo {
        guard try store.record() == nil else {
            throw CryptoVaultError.keyAlreadyExists
        }
        return try info(for: try store.create(requireHardware: configuration.requireHardware))
    }

    /// Reads the public facts of the key without loading the private key.
    ///
    /// - Returns: The key facts, or `nil` if there is no key.
    public func keyInfo() throws -> ECDSAKeyInfo? {
        guard let record = try store.record() else { return nil }
        return try info(for: record)
    }

    /// Signs a message.
    ///
    /// Pass the exact bytes the verifying party will check. They are signed
    /// unchanged. Never sign a parsed or re-encoded form.
    ///
    /// - Parameter message: The bytes to sign, at most
    ///   `ECDSAConfiguration.maximumMessageByteCount`.
    /// - Returns: The signature in `ECDSAFormat.signature`: 64 bytes for raw,
    ///   DER otherwise.
    /// - Throws: `messageTooLarge`, `keyUnavailable` (no key, or the key is
    ///   lost or invalidated) or `signingFailed`.
    public func sign(_ message: Data) throws -> Data {
        guard message.count <= configuration.maximumMessageByteCount else {
            throw CryptoVaultError.messageTooLarge
        }
        guard let record = try store.record() else {
            throw CryptoVaultError.keyUnavailable
        }

        let key = try store.signingKey()
        guard key.publicKey.x963Representation == record.publicKey else {
            throw CryptoVaultError.keyUnavailable
        }

        let format = configuration.format
        guard var raw = try? key.signature(for: message).rawRepresentation else {
            throw CryptoVaultError.signingFailed
        }
        if format.twin == .requireLowS {
            raw = ECDSAVerification.lowS(raw)
        }
        guard let publicKey = ECDSAKeyEncoding.encode(x963: record.publicKey, as: format.publicKey),
              let signature = ECDSAVerification.encode(raw: raw, as: format.signature),
              ECDSAVerification.isValid(
                  signature: signature, message: message, publicKey: publicKey, format: format
              )
        else {
            throw CryptoVaultError.signingFailed
        }
        return signature
    }

    /// Deletes the key and its wrapping key. Deleting a key that does not
    /// exist is not an error. A key created afterwards is a new enrollment:
    /// register its public key again.
    public func deleteKey() throws {
        try store.remove()
    }

    private func info(for record: StoredKeyRecord) throws -> ECDSAKeyInfo {
        guard let publicKey = ECDSAKeyEncoding.encode(
            x963: record.publicKey, as: configuration.format.publicKey
        ) else {
            throw CryptoVaultError.keyUnavailable
        }
        return ECDSAKeyInfo(publicKey: publicKey, protection: record.protection)
    }
}
