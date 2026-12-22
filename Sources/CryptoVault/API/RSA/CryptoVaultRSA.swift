//
//  CryptoVaultRSA.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// Holds the two RSA jobs of one service: signing and unwrapping. Checking a
/// signature (`verify`) and wrapping a key (`wrap`) are the other halves. They
/// are static, so any party that holds a public key calls them, with no key of
/// its own.
///
/// ## What the library does (the flow)
///
/// - **Key storage.** The Secure Enclave cannot hold an RSA key. The library
///   creates the key in software, encrypts the private key with a P-256 key
///   and keeps only the wrapped bytes in the Keychain (this device only,
///   unlocked only, never synced). The P-256 key lives in the Secure Enclave,
///   or is a non-extractable software key where there is none, and the key
///   reports `CryptoVaultKeyProtection.hardwareWrapped` or `.software`. The
///   private key is plain bytes in app memory for the length of one `sign` or
///   `unwrap` call.
/// - **Two slots.** One service holds one signing key and one unwrapping key,
///   in separate slots with separate wrapping keys. The signing key only
///   signs and the unwrapping key only unwraps, so one RSA key never does
///   both jobs. Each slot has its own generate, info and delete calls.
/// - **Key generation.** The key is 3072 bits. Under
///   `CryptoVaultRSAModulusPolicy.allow2048Fallback` it is 2048 bits when a
///   3072-bit key cannot be made, and never smaller. The real size is
///   reported.
/// - **Signing.** `sign` signs the bytes you pass, unchanged, with PSS,
///   SHA-256, MGF1 with SHA-256 and a 32-byte salt. The message is hashed
///   once, inside the signing call. You supply no salt. PSS is randomized, so
///   the same message gives different, equally valid signatures. Do not use
///   signature bytes as a message ID or a deduplication key.
/// - **Own check.** Every signature is verified with the same profile as
///   `verify` before it is returned.
/// - **Verification.** `verify` fixes the suite: PSS with SHA-256, MGF1 with
///   SHA-256 and a 32-byte salt. The salt length is not read from the
///   signature. A signature made with another salt length, and a PKCS#1 v1.5
///   signature, do not verify. There is no v1.5 path. It checks the public key
///   before use (strict DER in the encoding you name, an odd modulus of 2048
///   to 4096 bits, and the exponent 65537), rejects a signature whose length
///   is not the length of the modulus, verifies exactly the bytes you pass and
///   throws one error for every failure.
/// - **Unwrapping.** `unwrap` uses OAEP with SHA-256, MGF1 with SHA-256 and an
///   empty label. The wrapped key must be as long as the modulus, and the
///   unwrapped key must be 32 bytes. A wrong length, bad padding, a wrong
///   unwrapped length and a key made for another public key all throw
///   `decryptionFailed`, so a caller cannot tell which check failed.
/// - **Wrapping.** `wrap` fixes the suite the same way (OAEP, SHA-256, MGF1
///   with SHA-256, empty label) and accepts a 256-bit key only, so no user
///   data goes through RSA. It checks the public key like `verify` does and
///   returns exactly as many bytes as the modulus (256 for 2048 bits, 384 for
///   3072 bits). Every call wraps afresh, so two wraps of one key differ. It
///   throws one error for every failure.
/// - **No overwrite.** A key is never replaced. Replacing one means deleting it
///   first.
///
/// RSA moves a key and nothing else. Encrypt the data itself with
/// `CryptoVaultAES` under the unwrapped key. Prefer `CryptoVaultHPKE` when
/// both parties support it, and use RSA when an existing peer requires it.
///
/// ## What your app decides (the contract)
///
/// The library does not read, build or wrap the message. Your app decides:
/// the layout of the signed bytes, the label per flow, the key ID, the payload
/// that carries the signature or the wrapped key, the `aad` for
/// `CryptoVaultAES`, the freshness window, the replay rule, whether a software
/// key is acceptable, whether to ask the user before each use, rotation, and
/// throttling of repeated failures. `CryptoVaultRSAConfiguration` and
/// `maximumMessageByteCount` carry the choices the library enforces and does
/// not make. One service holds one signing key and one unwrapping key. To
/// rotate, create a value with another service.
///
/// For `verify` and `wrap`, your app also decides where the public key comes
/// from: a registry, a pinned value or another authenticated source, never the
/// message it protects. Rebuild the signed bytes from your own state, then
/// verify, and do not act on the content before `verify` succeeds. A valid
/// signature proves only that the key holder signed these bytes, and grants no
/// permission. Your app decides which key sizes and protection levels it
/// accepts from a peer. Use one fresh AES key per message and never reuse a
/// wrapped key. OAEP takes no context from this library, so bind the flow
/// label, the key ID and your identifiers through the `aad` you pass to
/// `CryptoVaultAES`.
///
/// RSA has no forward secrecy and does not authenticate the party that wraps.
/// A later leak of the private key opens every wrapped key that was recorded.
///
/// `generateSigningKey` and `generateUnwrappingKey` take up to a few seconds
/// on a phone. Call each once, before the first use, and off the thread that
/// draws the interface.
///
/// ## Key loss
///
/// A reinstall, a restore, a device change, a lost Secure Enclave key or a
/// change of enrolled biometrics under `.biometryCurrentSet` makes a private
/// key unrecoverable. `sign` or `unwrap` then throws
/// `CryptoVaultError.keyUnavailable`. Delete the key, create a new one and
/// register its public key with the other party again. Keep no data whose
/// only copy is encrypted to the unwrapping key.
///
/// Swift cannot zero `Data`, `SymmetricKey` or a `SecKey` reliably, so the
/// private key bytes are cleared on a best-effort basis.
public struct CryptoVaultRSA: Sendable {
    private let configuration: ResolvedRSAKeyConfiguration
    private let maximumMessageByteCount: Int
    private let signingVault: any RSAKeyVault
    private let unwrappingVault: any RSAKeyVault

    /// Creates a handle backed by the Keychain and the Secure Enclave.
    ///
    /// - Parameters:
    ///   - configuration: Options. Your app supplies every value.
    ///   - maximumMessageByteCount: The largest message `sign` accepts, in
    ///     bytes. PSS hashes the whole message in one call, so a limit has to
    ///     exist. Sign a digest of large data instead of the data. It must be
    ///     at least 1.
    /// - Throws: `CryptoVaultError.invalidConfiguration` for an empty or
    ///   oversized service name, or a size limit below 1.
    public init(configuration: CryptoVaultRSAConfiguration, maximumMessageByteCount: Int) throws {
        let resolved = try ResolvedRSAKeyConfiguration(configuration)
        guard maximumMessageByteCount >= 1 else { throw CryptoVaultError.invalidConfiguration }
        self.configuration = resolved
        self.maximumMessageByteCount = maximumMessageByteCount
        self.signingVault = KeychainRSAKeyVault(service: resolved.service, purpose: .signing)
        self.unwrappingVault = KeychainRSAKeyVault(service: resolved.service, purpose: .unwrapping)
    }

    init(
        configuration: CryptoVaultRSAConfiguration,
        maximumMessageByteCount: Int,
        signingVault: any RSAKeyVault,
        unwrappingVault: any RSAKeyVault
    ) throws {
        self.configuration = try ResolvedRSAKeyConfiguration(configuration)
        guard maximumMessageByteCount >= 1 else { throw CryptoVaultError.invalidConfiguration }
        self.maximumMessageByteCount = maximumMessageByteCount
        self.signingVault = signingVault
        self.unwrappingVault = unwrappingVault
    }

    // MARK: Signing key

    /// Creates the signing key for this service.
    ///
    /// Run it once, before the first use, and register the returned public key,
    /// size and protection level with the party that verifies.
    ///
    /// - Returns: The public key in `CryptoVaultRSAConfiguration.publicKeyEncoding`,
    ///   the real modulus size and the protection level.
    /// - Throws: `keyAlreadyExists` if this service already has a signing key,
    ///   `hardwareUnavailable` if `requireHardware` or a user authentication
    ///   level needs the Secure Enclave and there is none, or `storageFailed`.
    public func generateSigningKey() throws -> CryptoVaultRSAKeyInfo {
        let record = try RSASuite.provision(into: signingVault, configuration: configuration)
        return try RSASuite.info(for: record, encoding: configuration.publicKeyEncoding)
    }

    /// Reads the public facts of the signing key without unwrapping the
    /// private key.
    ///
    /// - Returns: The key facts, or `nil` if there is no signing key.
    public func signingKeyInfo() throws -> CryptoVaultRSAKeyInfo? {
        guard let record = try signingVault.record() else { return nil }
        return try RSASuite.info(for: record, encoding: configuration.publicKeyEncoding)
    }

    /// Signs a message with the signing key.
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
        guard let record = try signingVault.record(),
              let publicKey = RSAKeyCodec.publicKey(from: record.publicKey, encoding: .pkcs1)
        else {
            throw CryptoVaultError.keyUnavailable
        }

        let key = try RSASuite.loadPrivateKey(from: signingVault, record: record)
        guard let signature = RSASuite.sign(message, with: key),
              RSASuite.isValid(signature: signature, message: message, publicKey: publicKey)
        else {
            throw CryptoVaultError.signingFailed
        }
        return signature
    }

    /// Deletes the signing key and its wrapping key. Deleting a key that does
    /// not exist is not an error. A key created afterwards is a new
    /// enrollment: register its public key again.
    public func deleteSigningKey() throws {
        try signingVault.remove()
    }

    /// Verifies `signature` over `message` with `publicKey`.
    ///
    /// - Parameters:
    ///   - signature: The RSA-PSS signature, as long as the modulus.
    ///   - message: The exact bytes that were signed.
    ///   - publicKey: An RSA public key in `encoding`.
    ///   - encoding: How `publicKey` is written. Every party uses the one your
    ///     app chose.
    /// - Throws: `CryptoVaultError.verificationFailed` for every failure.
    public static func verify(
        _ signature: Data,
        for message: Data,
        publicKey: Data,
        encoding: CryptoVaultRSAPublicKeyEncoding
    ) throws {
        // Re-base the indices so a Data slice behaves like a fresh Data.
        guard let validated = RSAKeyCodec.publicKey(from: Data(publicKey), encoding: encoding),
              RSASuite.isValid(signature: Data(signature), message: Data(message), publicKey: validated)
        else {
            throw CryptoVaultError.verificationFailed
        }
    }

    // MARK: Unwrapping key

    /// Creates the unwrapping key for this service.
    ///
    /// Run it once, before the first use, and give the returned public key,
    /// size and protection level to the party that wraps.
    ///
    /// - Returns: The public key in `CryptoVaultRSAConfiguration.publicKeyEncoding`,
    ///   the real modulus size and the protection level.
    /// - Throws: `keyAlreadyExists` if this service already has an unwrapping
    ///   key, `hardwareUnavailable` if `requireHardware` or a user
    ///   authentication level needs the Secure Enclave and there is none, or
    ///   `storageFailed`.
    public func generateUnwrappingKey() throws -> CryptoVaultRSAKeyInfo {
        let record = try RSASuite.provision(into: unwrappingVault, configuration: configuration)
        return try RSASuite.info(for: record, encoding: configuration.publicKeyEncoding)
    }

    /// Reads the public facts of the unwrapping key without unwrapping the
    /// private key.
    ///
    /// - Returns: The key facts, or `nil` if there is no unwrapping key.
    public func unwrappingKeyInfo() throws -> CryptoVaultRSAKeyInfo? {
        guard let record = try unwrappingVault.record() else { return nil }
        return try RSASuite.info(for: record, encoding: configuration.publicKeyEncoding)
    }

    /// Unwraps a key made by `wrap` for this key's public key.
    ///
    /// Use the result only to open the data it protects. Do not act on any
    /// content before `CryptoVaultAES.decrypt` has verified the tag.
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

        guard let record = try unwrappingVault.record(),
              let publicKey = RSAKeyCodec.publicKey(from: record.publicKey, encoding: .pkcs1)
        else {
            throw CryptoVaultError.keyUnavailable
        }
        guard wrapped.count == publicKey.modulusByteCount else {
            throw CryptoVaultError.decryptionFailed
        }

        let key = try RSASuite.loadPrivateKey(from: unwrappingVault, record: record)
        guard var secret = RSASuite.unwrap(
            wrapped, with: key, modulusByteCount: publicKey.modulusByteCount
        ) else {
            throw CryptoVaultError.decryptionFailed
        }
        defer { secret.resetBytes(in: 0..<secret.count) }
        return SymmetricKey(data: secret)
    }

    /// Deletes the unwrapping key and its wrapping key. Deleting a key that
    /// does not exist is not an error. A key created afterwards is a new key:
    /// give its public key to the party that wraps again.
    public func deleteUnwrappingKey() throws {
        try unwrappingVault.remove()
    }

    /// Wraps `key` to `publicKey`.
    ///
    /// - Parameters:
    ///   - key: A 256-bit key, for example from `CryptoVaultAES.generateKey()`.
    ///   - publicKey: An RSA public key in `encoding`.
    ///   - encoding: How `publicKey` is written. Every party uses the one your
    ///     app chose.
    /// - Returns: The wrapped key, as long as the modulus.
    /// - Throws: `CryptoVaultError.wrappingFailed` for every failure.
    public static func wrap(
        _ key: SymmetricKey,
        publicKey: Data,
        encoding: CryptoVaultRSAPublicKeyEncoding
    ) throws -> Data {
        var bytes = key.withUnsafeBytes { Data($0) }
        defer { bytes.resetBytes(in: 0..<bytes.count) }

        guard let validated = RSAKeyCodec.publicKey(from: Data(publicKey), encoding: encoding),
              let wrapped = RSASuite.wrap(bytes, to: validated)
        else {
            throw CryptoVaultError.wrappingFailed
        }
        return wrapped
    }
}
