//
//  KeychainP256AgreementKeyStore.swift
//  CryptoVault
//

import CryptoKit
import Foundation
import Security

/// Stores the record as a Keychain generic password item (this device only,
/// unlocked only, never synced). A hardware key is the opaque Secure Enclave
/// blob and needs no wrapping. A software key is wrapped by a non-extractable
/// Keychain key. The service name is the only thing that tells two keys apart.
struct KeychainP256AgreementKeyStore: P256AgreementKeyStore {
    let service: String

    private var store: KeychainRecordStore {
        KeychainRecordStore(
            service: service,
            account: "ecdh-p256",
            publicKeyByteCount: StoredKeyRecord.ecdsaPublicKeyByteCount
        )
    }

    func record() throws -> StoredKeyRecord? {
        try store.record()
    }

    func create(requireHardware: Bool) throws -> StoredKeyRecord {
        guard try record() == nil else {
            throw CryptoVaultError.keyAlreadyExists
        }

        if SecKeyWrapping.isHardwareAvailable, let key = try? P256AgreementKeys.makeEnclaveKey() {
            let record = StoredKeyRecord(
                protection: .hardware,
                publicKey: key.publicKey.x963Representation,
                keyData: key.dataRepresentation
            )
            try store.add(record)
            return record
        }
        guard !requireHardware else { throw CryptoVaultError.hardwareUnavailable }
        return try createSoftware()
    }

    func agreementKey() throws -> any P256AgreementPrivateKey {
        guard let record = try record() else { throw CryptoVaultError.keyUnavailable }

        switch record.protection {
        case .hardware:
            return try P256AgreementKeys.restoreEnclaveKey(record.keyData)
        case .software:
            var scalar = try wrappingVault.unwrap(record.keyData)
            defer { scalar.resetBytes(in: 0..<scalar.count) }
            guard let key = try? P256.KeyAgreement.PrivateKey(rawRepresentation: scalar) else {
                throw CryptoVaultError.keyUnavailable
            }
            return key
        case .hardwareWrapped:
            throw CryptoVaultError.keyUnavailable  // an Ed25519 and RSA protection level
        }
    }

    func remove() throws {
        try store.delete()
        try wrappingVault.remove()
    }

    // MARK: - Software key

    private func createSoftware() throws -> StoredKeyRecord {
        // The record says `.software` whatever wraps the scalar. The enclave
        // path above holds the agreement key itself and reports `.hardware`.
        let wrapping = wrappingVault
        _ = try wrapping.create(requireHardware: false, authentication: .none)

        do {
            let privateKey = P256.KeyAgreement.PrivateKey()
            var scalar = privateKey.rawRepresentation
            defer { scalar.resetBytes(in: 0..<scalar.count) }

            let record = StoredKeyRecord(
                protection: .software,
                publicKey: privateKey.publicKey.x963Representation,
                keyData: try wrapping.wrap(scalar)
            )
            try store.add(record)
            return record
        } catch {
            try? wrapping.remove()
            throw error
        }
    }

    private var wrappingVault: any WrappingKeyVault {
        KeychainWrappingKeyVault(service: service, name: KeychainWrappingKeyVault.ecdhP256Name)
    }
}
