//
//  KeychainSeedVault.swift
//  CryptoVault
//

import Foundation
import Security

/// Stores the record as a Keychain generic password item (this device only,
/// unlocked only, never synced), and the wrapping key as a Keychain key. The
/// service name is the only thing that tells two keys apart.
struct KeychainSeedVault: SeedVault {
    let service: String

    private var store: KeychainRecordStore {
        KeychainRecordStore(
            service: service,
            account: "ed25519",
            publicKeyByteCount: StoredKeyRecord.ed25519PublicKeyByteCount
        )
    }

    func record() throws -> StoredKeyRecord? {
        try store.record()
    }

    func create(
        seed: Data,
        publicKey: Data,
        requireHardware: Bool
    ) throws -> StoredKeyRecord {
        guard try record() == nil else {
            throw CryptoVaultError.keyAlreadyExists
        }

        let tag = wrappingKeyTag
        try SecKeyWrapping.deleteKey(tag: tag)  // an orphan from an earlier failure

        let wrappingKey: SecKey
        let protection: KeyProtection
        if SecKeyWrapping.isHardwareAvailable {
            do {
                wrappingKey = try SecKeyWrapping.makeKey(tag: tag, hardware: true)
                protection = .hardwareWrapped
            } catch {
                guard !requireHardware else { throw CryptoVaultError.hardwareUnavailable }
                wrappingKey = try SecKeyWrapping.makeKey(tag: tag, hardware: false)
                protection = .software
            }
        } else {
            guard !requireHardware else { throw CryptoVaultError.hardwareUnavailable }
            wrappingKey = try SecKeyWrapping.makeKey(tag: tag, hardware: false)
            protection = .software
        }

        do {
            let wrapped = try SecKeyWrapping.wrap(seed, with: wrappingKey)
            let record = StoredKeyRecord(
                protection: protection, publicKey: publicKey, keyData: wrapped
            )

            try store.add(record)
            return record
        } catch {
            try? SecKeyWrapping.deleteKey(tag: tag)
            throw error
        }
    }

    func seed() throws -> Data {
        guard let record = try record(),
              let wrappingKey = try SecKeyWrapping.loadKey(tag: wrappingKeyTag)
        else {
            throw CryptoVaultError.keyUnavailable
        }
        return try SecKeyWrapping.unwrap(record.keyData, with: wrappingKey)
    }

    func remove() throws {
        try store.delete()
        try SecKeyWrapping.deleteKey(tag: wrappingKeyTag)
    }

    // MARK: - Names

    private var wrappingKeyTag: Data {
        Data("\(service).ed25519.wrap".utf8)
    }
}
