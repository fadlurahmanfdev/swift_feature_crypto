//
//  CryptoVaultECDSA.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// Creates one ECDSA P-256 signing key and signs with it. `verify` is the other
/// half of the scheme. It is static, so any party that holds a public key calls
/// it, with no key of its own.
///
/// ## What the library does (the flow)
///
/// - **Key storage.** The Secure Enclave holds P-256 keys, so the key is
///   created inside it and never leaves the chip. Only an opaque blob that
///   works on this device is kept in the Keychain (this device only, unlocked
///   only, never synced). Where there is no Secure Enclave, the key is a
///   software key wrapped by a non-extractable key, and the handle reports
///   `CryptoVaultKeyProtection.software`. A hardware key reports `CryptoVaultKeyProtection.hardware`.
/// - **Key generation.** The key comes from a secure random source and the
///   public key is derived from it. A public key is never passed into the
///   signing call.
/// - **Signing.** `sign` signs the bytes you pass, unchanged, with
///   P-256 and SHA-256. The message is hashed once, inside the signing call.
///   You never supply a nonce. The same message gives different, equally
///   valid signatures. Do not use signature bytes as a message ID or a
///   deduplication key.
/// - **Twin policy.** Under `CryptoVaultECDSATwinPolicy.requireLowS` `sign` returns
///   the signature with the lower `s`. Under `acceptBoth` it returns what the
///   key produced.
/// - **Own check.** Every signature is verified with the same profile as
///   `verify` (length or strict DER, `r` and `s` in range, twin policy,
///   public key) before it is returned.
/// - **No overwrite.** A key is never replaced. Replacing one means deleting it
///   first.
/// - **Verification.** `verify` needs no key and reads nothing but its arguments:
///   - Fixes the curve (P-256) and the hash (SHA-256). The message is hashed
///     once, inside the check.
///   - Decodes the signature in the encoding you name. A raw signature must be
///     exactly 64 bytes. A DER signature must be strict DER: BER forms, trailing
///     bytes, negative integers and padded integers are rejected.
///   - Rejects a signature where `r` or `s` is 0 or not below the group order.
///   - Applies your twin policy. Under `requireLowS` a signature with a high `s`
///     is rejected, and a signature with a low `s` is accepted.
///   - Decodes and validates the public key in the encoding you name: it must be
///     on the P-256 curve, not the point at infinity, with in-range coordinates.
///     A compressed point, another curve and trailing bytes are rejected.
///   - Verifies exactly the bytes you pass. It reads and parses nothing.
///   - Applies the same profile that `sign` applies to its own
///     signatures, so every party accepts and rejects the same inputs.
///   - Throws one error for every failure, with no detail about the cause.
///
/// ## What your app decides (the contract)
///
/// The library does not read, build or wrap the message. Your app decides:
/// the layout of the signed bytes, the label per flow, the key ID (if there is
/// one, and how wide it is), the payload that carries the signature, the
/// freshness window, the replay rule, whether a software key is acceptable,
/// and whether to ask the user before each use. The encodings, the twin
/// policy, `requireHardware` and the size limit are set in
/// `CryptoVaultECDSAConfiguration`. The library enforces them and chooses none of them.
///
/// One value holds one key, named by `CryptoVaultECDSAConfiguration.service`. To keep
/// several keys, or to rotate, create one per service.
///
/// For `verify`, your app also decides:
///
/// - The public key encoding, the signature encoding and the twin policy, in
///   `CryptoVaultECDSAFormat`. There is no default, and the format never comes from the
///   message.
/// - Where the public key comes from: a registry or another authenticated
///   source, never the message it protects.
/// - The layout of the signed bytes and the label per flow. Rebuild them from
///   your own state, then verify. Do not act on the content before this call
///   succeeds.
/// - The freshness window, the challenge and the replay rule. A valid
///   signature proves only that the key holder signed these bytes.
/// - Which key may sign what. A valid signature grants no permission.
/// - Never use signature bytes as a message ID or a deduplication key. A
///   signature has a twin that verifies as well.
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
public struct CryptoVaultECDSA: Sendable {
    private let configuration: ResolvedECDSAConfiguration
    private let store: any ECDSAKeyStore

    /// Creates a key handle backed by the Keychain and the Secure Enclave.
    ///
    /// - Parameter configuration: Options. Your app supplies every value.
    /// - Throws: `CryptoVaultError.invalidConfiguration` for an empty or
    ///   oversized service name, or a size limit below 1.
    public init(configuration: CryptoVaultECDSAConfiguration) throws {
        let resolved = try ResolvedECDSAConfiguration(configuration)
        self.configuration = resolved
        self.store = KeychainECDSAKeyStore(service: resolved.service)
    }

    init(configuration: CryptoVaultECDSAConfiguration, store: any ECDSAKeyStore) throws {
        self.configuration = try ResolvedECDSAConfiguration(configuration)
        self.store = store
    }

    /// Creates the signing key for this service.
    ///
    /// Run it once, before the first use, and register the returned public key
    /// and protection level with the party that verifies.
    ///
    /// - Returns: The public key in `CryptoVaultECDSAFormat.publicKey` and the protection
    ///   level.
    /// - Throws: `keyAlreadyExists` if this service already has a key,
    ///   `hardwareUnavailable` if `requireHardware` is set and there is no
    ///   Secure Enclave, or `storageFailed`.
    public func generateKey() throws -> CryptoVaultECDSAKeyInfo {
        guard try store.record() == nil else {
            throw CryptoVaultError.keyAlreadyExists
        }
        return try info(for: try store.create(requireHardware: configuration.requireHardware))
    }

    /// Reads the public facts of the key without loading the private key.
    ///
    /// - Returns: The key facts, or `nil` if there is no key.
    public func keyInfo() throws -> CryptoVaultECDSAKeyInfo? {
        guard let record = try store.record() else { return nil }
        return try info(for: record)
    }

    /// Signs a message.
    ///
    /// Pass the exact bytes the verifying party will check. They are signed
    /// unchanged. Never sign a parsed or re-encoded form.
    ///
    /// - Parameter message: The bytes to sign, at most
    ///   `CryptoVaultECDSAConfiguration.maximumMessageByteCount`.
    /// - Returns: The signature in `CryptoVaultECDSAFormat.signature`: 64 bytes for raw,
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

    private func info(for record: StoredKeyRecord) throws -> CryptoVaultECDSAKeyInfo {
        guard let publicKey = ECDSAKeyEncoding.encode(
            x963: record.publicKey, as: configuration.format.publicKey
        ) else {
            throw CryptoVaultError.keyUnavailable
        }
        return CryptoVaultECDSAKeyInfo(publicKey: publicKey, protection: record.protection)
    }
    /// Verifies `signature` over `message` with `publicKey`.
    ///
    /// - Parameters:
    ///   - signature: The signature in `format.signature`.
    ///   - message: The exact bytes that were signed.
    ///   - publicKey: The public key in `format.publicKey`.
    ///   - format: The encodings and the twin policy your app agreed on.
    /// - Throws: `CryptoVaultError.verificationFailed` for every failure.
    public static func verify(
        _ signature: Data,
        for message: Data,
        publicKey: Data,
        format: CryptoVaultECDSAFormat
    ) throws {
        guard ECDSAVerification.isValid(
            signature: signature, message: message, publicKey: publicKey, format: format
        ) else {
            throw CryptoVaultError.verificationFailed
        }
    }
}
