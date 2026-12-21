//
//  KeychainECDSAKeyStore.swift
//  CryptoVault
//

import CryptoKit
import Foundation
import Security

/// Stores the record as a Keychain generic password item (this device only,
/// unlocked only, never synced). A hardware key is the opaque Secure Enclave
/// blob and needs no wrapping. A software key is wrapped by a non-extractable
/// Keychain key. The service name is the only thing that tells two keys apart.
struct KeychainECDSAKeyStore: ECDSAKeyStore {
    let service: String

    private var store: KeychainRecordStore {
        KeychainRecordStore(
            service: service,
            account: "ecdsa-p256",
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

        if SecKeyWrapping.isHardwareAvailable, let key = try? ECDSAKeys.makeEnclaveKey() {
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

    func signingKey() throws -> any P256SigningKey {
        guard let record = try record() else { throw CryptoVaultError.keyUnavailable }

        switch record.protection {
        case .hardware:
            return try ECDSAKeys.restoreEnclaveKey(record.keyData)
        case .software:
            guard let wrappingKey = try SecKeyWrapping.loadKey(tag: wrappingKeyTag) else {
                throw CryptoVaultError.keyUnavailable
            }
            var scalar = try SecKeyWrapping.unwrap(record.keyData, with: wrappingKey)
            defer { scalar.resetBytes(in: 0..<scalar.count) }
            guard let key = try? P256.Signing.PrivateKey(rawRepresentation: scalar) else {
                throw CryptoVaultError.keyUnavailable
            }
            return key
        case .hardwareWrapped:
            throw CryptoVaultError.keyUnavailable  // an Ed25519 protection level
        }
    }

    func remove() throws {
        try store.delete()
        try SecKeyWrapping.deleteKey(tag: wrappingKeyTag)
    }

    // MARK: - Software key

    private func createSoftware() throws -> StoredKeyRecord {
        let tag = wrappingKeyTag
        try SecKeyWrapping.deleteKey(tag: tag)  // an orphan from an earlier failure
        let wrappingKey = try SecKeyWrapping.makeKey(tag: tag, hardware: false)

        do {
            let privateKey = P256.Signing.PrivateKey()
            var scalar = privateKey.rawRepresentation
            defer { scalar.resetBytes(in: 0..<scalar.count) }

            let record = StoredKeyRecord(
                protection: .software,
                publicKey: privateKey.publicKey.x963Representation,
                keyData: try SecKeyWrapping.wrap(scalar, with: wrappingKey)
            )
            try store.add(record)
            return record
        } catch {
            try? SecKeyWrapping.deleteKey(tag: tag)
            throw error
        }
    }

    private var wrappingKeyTag: Data {
        Data("\(service).ecdsa-p256.wrap".utf8)
    }
}
