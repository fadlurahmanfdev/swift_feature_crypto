//
//  CryptoVaultP256.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// Holds one P-256 key. The name is the curve, not a job, so the same key type
/// can take more operations later. Today it decrypts. Encrypting to its public
/// key is the other half: any party that holds the public key calls the static
/// `encrypt(_:publicKey:)`, with no key of its own.
///
/// The Secure Enclave holds P-256 keys only, so it cannot hold an AES key, an
/// Ed25519 seed or an RSA key. It holds this key, and any secret bytes are
/// encrypted to it. This type does those two things and nothing else. It does
/// not generate your secret and it does not save the encrypted bytes: use a
/// `CryptoVaultSecureDataStore` such as `CryptoVaultKeychainDataStore`, or `CryptoVaultSecureEnclaveKeyStore`
/// when you want both in one place.
///
/// ## What the library does (the flow)
///
/// - Key storage. The key is created inside the Secure Enclave and never
///   leaves it. Where there is none, it is a non-extractable software key in
///   the Keychain and the key reports `CryptoVaultKeyProtection.software`. Either way the
///   Keychain item stays on this device, readable while the device is unlocked,
///   and never syncs.
/// - Encrypting. `encrypt` uses the key's own public key, which needs no
///   enclave and no user. The algorithm and the output are those of
///   `encrypt(_:publicKey:)`.
/// - Encrypting to a public key. `encrypt(_:publicKey:)` fixes the algorithm:
///   ECIES on P-256 with a fresh ephemeral key per call, X9.63 key derivation
///   with SHA-256, AES-GCM. You supply no nonce and no key derivation input.
///   It returns `ephemeral public key (65) | ciphertext (n) | tag (16)` as the
///   Security framework produces it. The bytes only open on Apple platforms.
///   It checks the public key before use: 65 bytes, uncompressed, on the
///   curve, not the point at infinity, not another curve. It throws one error
///   for every failure and never says why.
/// - Decrypting. `decrypt` runs inside the Secure Enclave for a hardware key
///   and applies the `CryptoVaultUserAuthentication` level.
/// - No overwrite. A key is never replaced. Replacing one means deleting it
///   first.
///
/// ## What your app decides (the contract)
///
/// `requireHardware` and `userAuthentication`, in `CryptoVaultP256Configuration`.
/// What the secret is, where the encrypted bytes go, their layout, a version,
/// a key ID, rotation, and what to do after `keyUnavailable`. The algorithm
/// takes no context bytes, so an encrypted secret is not bound to a record or a
/// label. Bind it yourself, for example through the account it is saved under,
/// or by putting the encrypted bytes inside your own authenticated envelope.
/// Take the public key for `encrypt(_:publicKey:)` from a source you trust,
/// never from the message it protects.
///
/// One `CryptoVaultP256` holds one key, named by the service. To keep several
/// keys, or to rotate, create one per service.
///
/// ## Key loss
///
/// A reinstall, a restore, a device change, a lost Secure Enclave key or a
/// change of enrolled biometrics under `.biometryCurrentSet` makes the key
/// unrecoverable. `decrypt` then throws `CryptoVaultError.keyUnavailable` and
/// every secret it encrypted is gone. Keep no data whose only copy is
/// encrypted under such a secret.
///
/// After `decrypt` the secret is plain bytes in app memory. The Secure Enclave
/// protects it at rest, not while it is in use. Swift cannot zero `Data` or
/// `SymmetricKey` reliably, so use the secret and drop it.
public struct CryptoVaultP256: Sendable {
    private let configuration: ResolvedWrappingKeyConfiguration
    private let vault: any WrappingKeyVault

    /// Creates a key handle backed by the Keychain and the Secure
    /// Enclave.
    ///
    /// - Throws: `CryptoVaultError.invalidConfiguration` for an empty or
    ///   oversized service name.
    public init(configuration: CryptoVaultP256Configuration) throws {
        let resolved = try ResolvedWrappingKeyConfiguration(configuration)
        self.configuration = resolved
        self.vault = KeychainWrappingKeyVault(
            service: resolved.service, name: KeychainWrappingKeyVault.wrappingKeyName
        )
    }

    init(configuration: CryptoVaultP256Configuration, vault: any WrappingKeyVault) throws {
        self.configuration = try ResolvedWrappingKeyConfiguration(configuration)
        self.vault = vault
    }

    /// Creates the key for this service.
    ///
    /// - Returns: The public key and the protection level.
    /// - Throws: `keyAlreadyExists` if this service already has a key,
    ///   `hardwareUnavailable` if `requireHardware` or a user authentication
    ///   level needs the Secure Enclave and there is none, or `storageFailed`.
    public func generateKey() throws -> CryptoVaultP256Info {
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
    public func keyInfo() throws -> CryptoVaultP256Info? {
        try vault.info()
    }

    /// Encrypts `secret` with this key's public key.
    ///
    /// - Throws: `wrappingFailed` for every failure, including a missing key.
    public func encrypt(_ secret: Data) throws -> Data {
        do {
            return try vault.wrap(secret)
        } catch {
            throw CryptoVaultError.wrappingFailed
        }
    }

    /// Decrypts a value made by `encrypt` or by `CryptoVaultP256` for this key's public
    /// key.
    ///
    /// - Throws: `keyUnavailable` when the key is missing or lost, or the bytes
    ///   are not a value encrypted to this key (one case, no detail, so a lost key
    ///   and a changed byte look the same), and `userAuthenticationFailed` when
    ///   the user cancelled or failed the prompt. The key is intact in that
    ///   case.
    public func decrypt(_ encrypted: Data) throws -> Data {
        try vault.unwrap(Data(encrypted))
    }

    /// Deletes the key. Deleting a key that does not exist is not an error.
    /// Every secret it encrypted is unrecoverable afterwards.
    public func deleteKey() throws {
        try vault.remove()
    }

    /// Encrypts `secret` to `publicKey`.
    ///
    /// - Parameters:
    ///   - secret: The bytes to protect, for example a 32-byte AES key.
    ///   - publicKey: A P-256 public key in SEC 1 uncompressed form (65 bytes),
    ///     as `CryptoVaultP256Info.publicKey`. Take it from a source you trust,
    ///     never from the message it protects.
    /// - Throws: `CryptoVaultError.wrappingFailed` for every failure.
    public static func encrypt(_ secret: Data, publicKey: Data) throws -> Data {
        guard let key = ECDSAKeyEncoding.publicKey(from: Data(publicKey), encoding: .x963),
              let secKey = try? SecKeyWrapping.makePublicKey(x963: key.x963Representation),
              let wrapped = try? SecKeyWrapping.wrap(secret, to: secKey)
        else {
            throw CryptoVaultError.wrappingFailed
        }
        return wrapped
    }
}
