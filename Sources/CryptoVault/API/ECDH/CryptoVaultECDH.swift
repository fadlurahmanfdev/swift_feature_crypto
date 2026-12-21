//
//  P256AgreementKey.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// A P-256 key for key agreement that outlives one exchange. It is created
/// inside the Secure Enclave and never leaves it. Any party that needs such a
/// key uses it the same way: create it once, give the public key to the other
/// party, and call `agree(with:)` with the other party's public key. A party
/// that needs a one-time key in memory uses `P256KeyPair` instead.
///
/// ## What the library does (the flow)
///
/// - Creates the key inside the Secure Enclave and keeps only an opaque blob
///   in the Keychain (this device only, unlocked only, never synced). Where
///   there is no Secure Enclave it uses a software key wrapped by a
///   non-extractable key, and reports `KeyProtection.software`. It never
///   hides the level.
/// - Agrees with a peer public key, as often as you call it. The key is used
///   for agreement only, never for signing.
/// - Returns the public key in the form of the configuration, and rejects a
///   peer public key that is not a point on the P-256 curve in the 65-byte SEC 1
///   form or the 91-byte SubjectPublicKeyInfo form. It throws `CryptoVaultError.keyAgreementFailed`
///   for every failure of the agreement.
/// - Throws `CryptoVaultError.keyUnavailable` when the key is missing, lost
///   or invalidated (a reinstall, a restore or a new device). The app creates
///   a new key and gives the new public key to the other party.
///
/// ## What your app decides (the contract)
///
/// - Whether to require hardware, the form of the public key and the service
///   name that names the key.
/// - How the public key reaches the other party, how it is registered and
///   how it is rotated or revoked.
/// - The salt, the `info` and the purpose of each derived key, see
///   `P256KeyAgreement`.
/// - That the other party uses a one-time key, so a later compromise of this
///   key does not open earlier exchanges. A long-lived key on both sides gives
///   the same keys every time.
///
/// Swift cannot zero `Data` or `SymmetricKey` reliably, so the scalar of a
/// software key is cleared on a best-effort basis.
public struct P256AgreementKey: Sendable {
    private let configuration: ResolvedP256AgreementConfiguration
    private let store: any P256AgreementKeyStore

    /// Creates a key holder backed by the Keychain and the Secure Enclave.
    ///
    /// - Parameter configuration: Options. Your app supplies every value.
    /// - Throws: `CryptoVaultError.invalidConfiguration` for an empty or
    ///   oversized service name.
    public init(configuration: P256AgreementConfiguration) throws {
        let resolved = try ResolvedP256AgreementConfiguration(configuration)
        self.configuration = resolved
        self.store = KeychainP256AgreementKeyStore(service: resolved.service)
    }

    init(configuration: P256AgreementConfiguration, store: any P256AgreementKeyStore) throws {
        self.configuration = try ResolvedP256AgreementConfiguration(configuration)
        self.store = store
    }

    /// Creates the key for this service.
    ///
    /// Run it once, before the first use, and give the returned public key and
    /// protection level to the other party.
    ///
    /// - Returns: The public key in the configured form and the protection
    ///   level.
    /// - Throws: `keyAlreadyExists` if this service already has a key,
    ///   `hardwareUnavailable` if `requireHardware` is set and there is no
    ///   Secure Enclave, or `storageFailed`.
    public func generateKey() throws -> P256AgreementKeyInfo {
        guard try store.record() == nil else {
            throw CryptoVaultError.keyAlreadyExists
        }
        let record = try store.create(requireHardware: configuration.requireHardware)
        return info(for: record)
    }

    /// Reads the public facts of the key without loading the private key.
    ///
    /// - Returns: The key facts, or `nil` if there is no key.
    public func keyInfo() throws -> P256AgreementKeyInfo? {
        guard let record = try store.record() else { return nil }
        return info(for: record)
    }

    /// Agrees on a shared secret with the other party.
    ///
    /// - Parameter peerPublicKey: The other party's public key, 65 bytes (SEC 1
    ///   uncompressed) or 91 bytes (SubjectPublicKeyInfo).
    /// - Returns: The agreement, from which you derive keys.
    /// - Throws: `keyUnavailable` (no key, or the key is lost or invalidated)
    ///   or `keyAgreementFailed` for a bad peer key or a failed agreement.
    public func agree(with peerPublicKey: Data) throws -> P256KeyAgreement {
        guard let record = try store.record() else {
            throw CryptoVaultError.keyUnavailable
        }
        let key = try store.agreementKey()
        guard key.publicKey.x963Representation == record.publicKey else {
            throw CryptoVaultError.keyUnavailable
        }
        return try P256KeyAgreement.agree(using: key, with: peerPublicKey)
    }

    private func info(for record: StoredKeyRecord) -> P256AgreementKeyInfo {
        P256AgreementKeyInfo(
            publicKey: P256PublicKeyCodec.encode(x963: record.publicKey, as: configuration.publicKeyEncoding),
            protection: record.protection
        )
    }

    /// Deletes the key and its wrapping key. Deleting a key that does not
    /// exist is not an error. A key created afterwards is a new key: give its
    /// public key to the other party again.
    public func deleteKey() throws {
        try store.remove()
    }
}
