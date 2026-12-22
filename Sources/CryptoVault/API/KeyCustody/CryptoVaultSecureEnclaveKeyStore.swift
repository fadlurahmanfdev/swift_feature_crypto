//
//  CryptoVaultSecureEnclaveKeyStore.swift
//  CryptoVault
//

import Foundation

/// Keeps secret bytes in the Keychain, encrypted to a P-256 key that lives in
/// the Secure Enclave. The bytes are whatever your app gives it: an AES key, an
/// Ed25519 seed, an RSA private key, a token. It never looks inside them.
///
/// It composes `CryptoVaultP256` (the enclave key) and `CryptoVaultKeychainDataStore`
/// (the Keychain bytes). It does not generate your secret: make the key with
/// its own scheme, for example `CryptoVaultAES.generateKey()`, and pass the bytes.
///
/// ## What the library does (the flow)
///
/// - `save` creates the enclave key on first use, encrypts the secret to it
///   (the output of `CryptoVaultP256`) and saves the encrypted bytes under the
///   account. The plain secret is never stored.
/// - `load` reads the encrypted bytes and decrypts them inside the Secure
///   Enclave, applying the `CryptoVaultUserAuthentication` level.
/// - No overwrite. A second `save` to the same account throws
///   `CryptoVaultError.keyAlreadyExists`. Replacing means deleting first.
/// - Where there is no Secure Enclave the key is a non-extractable software key
///   and `keyInfo` reports `CryptoVaultKeyProtection.software`. The library never hides it.
/// - Keychain items stay on this device and never sync.
///
/// ## What your app decides (the contract)
///
/// The configuration, the account names, what the bytes mean, a version or key
/// ID around them, rotation, and what to do after `keyUnavailable`. The
/// encryption takes no context bytes, so an encrypted item is not bound to its
/// account. Bind it yourself, for example by putting the account inside the
/// secret or inside your own envelope.
///
/// ## Key loss
///
/// A reinstall, a restore, a device change or a lost enclave key makes `load`
/// throw `CryptoVaultError.keyUnavailable`. A cancelled user prompt throws
/// `userAuthenticationFailed` and the key is intact.
///
/// After `load` the secret is plain bytes in app memory. Swift cannot zero
/// `Data` reliably, so use the secret and drop it.
public struct CryptoVaultSecureEnclaveKeyStore: Sendable {
    private let key: CryptoVaultP256
    private let store: any CryptoVaultSecureDataStore

    /// - Throws: `CryptoVaultError.invalidConfiguration` for an empty or
    ///   oversized service name.
    public init(configuration: CryptoVaultSecureEnclaveKeyStoreConfiguration) throws {
        self.key = try CryptoVaultP256(configuration: CryptoVaultP256Configuration(
            service: configuration.service,
            requireHardware: configuration.requireHardware,
            userAuthentication: configuration.userAuthentication
        ))
        self.store = try CryptoVaultKeychainDataStore(
            service: configuration.service, accessibility: configuration.accessibility
        )
    }

    init(key: CryptoVaultP256, store: any CryptoVaultSecureDataStore) {
        self.key = key
        self.store = store
    }

    /// Encrypts `secret` to the enclave key and saves it under `account`.
    ///
    /// - Throws: `keyAlreadyExists` if the account holds bytes,
    ///   `hardwareUnavailable` if the policy needs an enclave and there is
    ///   none, `wrappingFailed` or `storageFailed`.
    public func save(_ secret: Data, account: String) throws {
        guard try store.load(account: account) == nil else {
            throw CryptoVaultError.keyAlreadyExists
        }
        if try key.keyInfo() == nil {
            _ = try key.generateKey()
        }
        try store.save(try key.encrypt(secret), account: account)
    }

    /// - Returns: The secret, or `nil` if the account holds nothing.
    /// - Throws: `keyUnavailable` when the enclave key is lost or the bytes
    ///   were changed, `userAuthenticationFailed` when the user cancelled, or
    ///   `storageFailed`.
    public func load(account: String) throws -> Data? {
        guard let encrypted = try store.load(account: account) else { return nil }
        return try key.decrypt(encrypted)
    }

    /// Removes the saved item. A missing account is not an error. The enclave
    /// key stays, so other accounts still load.
    public func delete(account: String) throws {
        try store.delete(account: account)
    }

    /// The public facts of the enclave key, or `nil` before the first `save`.
    public func keyInfo() throws -> CryptoVaultP256Info? {
        try key.keyInfo()
    }

    /// Deletes the enclave key. Every item saved under it is unrecoverable
    /// afterwards. A missing key is not an error.
    public func deleteKey() throws {
        try key.deleteKey()
    }
}
