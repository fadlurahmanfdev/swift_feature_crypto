//
//  RSASigner.swift
//  CryptoVault
//

import Foundation

/// Creates one RSA signing key and signs with it. Checking a signature is the
/// other half of the scheme: any party calls `RSAVerifier`.
///
/// ## What the library does (the flow)
///
/// - **Key storage.** The Secure Enclave cannot hold an RSA key. The library
///   creates the key in software, encrypts the private key with a P-256 key
///   and keeps only the wrapped bytes in the Keychain (this device only,
///   unlocked only, never synced). The P-256 key lives in the Secure Enclave,
///   or is a non-extractable software key where there is none, and the key
///   reports `KeyProtection.hardwareWrapped` or `.software`. The private key
///   is plain bytes in app memory for the length of one `sign` call.
/// - **Key generation.** The key is 3072 bits. Under
///   `RSAModulusPolicy.allow2048Fallback` it is 2048 bits when a 3072-bit key
///   cannot be made, and never smaller. The real size is reported.
/// - **Signing.** The signer signs the bytes you pass, unchanged, with PSS,
///   SHA-256, MGF1 with SHA-256 and a 32-byte salt. The message is hashed
///   once, inside the signing call. You supply no salt. PSS is randomized, so
///   the same message gives different, equally valid signatures. Do not use
///   signature bytes as a message ID or a deduplication key.
/// - **Own check.** Every signature is verified with the same profile as
///   `RSAVerifier` before it is returned.
/// - **No overwrite.** A key is never replaced. Replacing one means deleting it
///   first.
/// - **One job.** This key only signs. `RSAUnwrappingKey` keeps its own key in
///   its own slot, and one RSA key never does both jobs.
///
/// ## What your app decides (the contract)
///
/// The library does not read, build or wrap the message. Your app decides: the
/// layout of the signed bytes, the label per flow, the key ID, the payload that
/// carries the signature, the freshness window, the replay rule, whether a
/// software key is acceptable, and whether to ask the user before each use.
/// `RSAKeyConfiguration` and `maximumMessageByteCount` carry the choices the
/// library enforces and does not make. One service holds one signing key. To
/// rotate, create a signer with another service.
///
/// `generateKey` takes up to a few seconds on a phone. Call it once, before the
/// first use, and off the thread that draws the interface.
///
/// ## Key loss
///
/// A reinstall, a restore, a device change or a lost Secure Enclave key makes
/// the private key unrecoverable. `sign` then throws
/// `CryptoVaultError.keyUnavailable`. Delete the key, create a new one and
/// register its public key with the party that verifies again.
///
/// Swift cannot zero `Data` or a `SecKey` reliably, so the private key bytes
/// are cleared on a best-effort basis.
public struct RSASigner: Sendable {
    private let configuration: ResolvedRSAKeyConfiguration
    private let maximumMessageByteCount: Int
    private let vault: any RSAKeyVault

    /// Creates a signer backed by the Keychain and the Secure Enclave.
    ///
    /// - Parameters:
    ///   - configuration: Options. Your app supplies every value.
    ///   - maximumMessageByteCount: The largest message `sign` accepts, in
    ///     bytes. PSS hashes the whole message in one call, so a limit has to
    ///     exist. Sign a digest of large data instead of the data. It must be
    ///     at least 1.
    /// - Throws: `CryptoVaultError.invalidConfiguration` for an empty or
    ///   oversized service name, or a size limit below 1.
    public init(configuration: RSAKeyConfiguration, maximumMessageByteCount: Int) throws {
        let resolved = try ResolvedRSAKeyConfiguration(configuration)
        guard maximumMessageByteCount >= 1 else { throw CryptoVaultError.invalidConfiguration }
        self.configuration = resolved
        self.maximumMessageByteCount = maximumMessageByteCount
        self.vault = KeychainRSAKeyVault(service: resolved.service, purpose: .signing)
    }

    init(
        configuration: RSAKeyConfiguration,
        maximumMessageByteCount: Int,
        vault: any RSAKeyVault
    ) throws {
        self.configuration = try ResolvedRSAKeyConfiguration(configuration)
        guard maximumMessageByteCount >= 1 else { throw CryptoVaultError.invalidConfiguration }
        self.maximumMessageByteCount = maximumMessageByteCount
        self.vault = vault
    }

    /// Creates the signing key for this signer's service.
    ///
    /// Run it once, before the first use, and register the returned public key,
    /// size and protection level with the party that verifies.
    ///
    /// - Returns: The public key in `RSAKeyConfiguration.publicKeyEncoding`,
    ///   the real modulus size and the protection level.
    /// - Throws: `keyAlreadyExists` if this service already has a signing key,
    ///   `hardwareUnavailable` if `requireHardware` or a user authentication
    ///   level needs the Secure Enclave and there is none, or `storageFailed`.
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

    /// Signs a message.
    ///
    /// Pass the exact bytes the verifying party will check. They are signed
    /// unchanged. Never sign a parsed or re-encoded form.
    ///
    /// - Parameter message: The bytes to sign, at most `maximumMessageByteCount`.
    /// - Returns: The signature, as long as the modulus.
    /// - Throws: `messageTooLarge`, `keyUnavailable` (no key, or the key is
    ///   lost or invalidated), `userAuthenticationFailed` when the user
    ///   cancelled or failed the prompt (the key is intact: ask again) or
    ///   `signingFailed`.
    public func sign(_ message: Data) throws -> Data {
        // Re-base the indices so a Data slice behaves like a fresh Data.
        let message = Data(message)
        guard message.count <= maximumMessageByteCount else {
            throw CryptoVaultError.messageTooLarge
        }
        guard let record = try vault.record(),
              let publicKey = RSAKeyCodec.publicKey(from: record.publicKey, encoding: .pkcs1)
        else {
            throw CryptoVaultError.keyUnavailable
        }

        let key = try RSASuite.loadPrivateKey(from: vault, record: record)
        guard let signature = RSASuite.sign(message, with: key),
              RSASuite.isValid(signature: signature, message: message, publicKey: publicKey)
        else {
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
