//
//  P256AgreementKeyStore.swift
//  CryptoVault
//

import CryptoKit
import Foundation
import Security

/// Keeps one P-256 agreement key at rest. The production implementation is
/// `KeychainP256AgreementKeyStore`, scoped by its service name. The tests use
/// an in-memory store.
protocol P256AgreementKeyStore: Sendable {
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
    func agreementKey() throws -> any P256AgreementPrivateKey

    /// Removes the record and the wrapping key. A missing key is not an error.
    func remove() throws
}

/// Creates and restores the Secure Enclave agreement key. Shared by the
/// Keychain store and the test store, so both run the same code.
enum P256AgreementKeys {
    /// A key created inside the Secure Enclave. It never leaves the chip, and
    /// `dataRepresentation` is an opaque blob that works on this device only.
    static func makeEnclaveKey() throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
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
        guard let key = try? SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access) else {
            throw CryptoVaultError.hardwareUnavailable
        }
        return key
    }

    static func restoreEnclaveKey(_ blob: Data) throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
        guard let key = try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob) else {
            throw CryptoVaultError.keyUnavailable
        }
        return key
    }
}
