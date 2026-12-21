//
//  ECDSAKeyStore.swift
//  CryptoVault
//

import CryptoKit
import Foundation
import Security

/// A P-256 private key that can sign. A software key and a Secure Enclave key
/// both satisfy it, so the signer does not care which one it holds.
protocol P256SigningKey {
    var publicKey: P256.Signing.PublicKey { get }
    func signature<D: DataProtocol>(for data: D) throws -> P256.Signing.ECDSASignature
}

extension P256.Signing.PrivateKey: P256SigningKey {}
extension SecureEnclave.P256.Signing.PrivateKey: P256SigningKey {}

/// Keeps one ECDSA P-256 key at rest. The production implementation is
/// `KeychainECDSAKeyStore`, scoped by its service name. The tests use an
/// in-memory store.
protocol ECDSAKeyStore: Sendable {
    /// The stored record, or `nil` when there is none.
    func record() throws -> StoredKeyRecord?

    /// Creates a key and stores it. Never overwrites. The record holds the
    /// public key in SEC 1 uncompressed form.
    ///
    /// - Throws: `keyAlreadyExists`, `hardwareUnavailable` (when
    ///   `requireHardware` and there is no Secure Enclave) or `storageFailed`.
    func create(requireHardware: Bool) throws -> StoredKeyRecord

    /// Loads the private key. Throws `keyUnavailable` when the key or its
    /// wrapping key is missing, lost or invalidated.
    func signingKey() throws -> any P256SigningKey

    /// Removes the record and the wrapping key. A missing key is not an error.
    func remove() throws
}

/// Creates and restores the two kinds of P-256 signing key. Shared by the
/// Keychain store and the test store, so both run the same code.
enum ECDSAKeys {
    /// A key created inside the Secure Enclave. It never leaves the chip, and
    /// `dataRepresentation` is an opaque blob that works on this device only.
    static func makeEnclaveKey() throws -> SecureEnclave.P256.Signing.PrivateKey {
        guard SecureEnclave.isAvailable else { throw CryptoVaultError.hardwareUnavailable }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage],
            &error
        ) else {
            throw CryptoVaultError.storageFailed
        }
        guard let key = try? SecureEnclave.P256.Signing.PrivateKey(accessControl: access) else {
            throw CryptoVaultError.hardwareUnavailable
        }
        return key
    }

    static func restoreEnclaveKey(_ blob: Data) throws -> SecureEnclave.P256.Signing.PrivateKey {
        guard let key = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob) else {
            throw CryptoVaultError.keyUnavailable
        }
        return key
    }
}
