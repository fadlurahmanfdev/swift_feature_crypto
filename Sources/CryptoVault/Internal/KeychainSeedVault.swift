//
//  KeychainSeedVault.swift
//  CryptoVault
//

import Foundation
import Security

/// Stores each record as a Keychain generic password item (this device only,
/// unlocked only, never synced), and each wrapping key as a Keychain key.
struct KeychainSeedVault: SeedVault {
    let service: String

    func record(for keyID: UInt32) throws -> StoredKeyRecord? {
        var query = baseQuery(for: keyID)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw CryptoVaultError.storageFailed
        }
        guard let record = StoredKeyRecord(encoded: data) else {
            throw CryptoVaultError.keyUnavailable
        }
        return record
    }

    func create(
        seed: Data,
        publicKey: Data,
        keyID: UInt32,
        requireHardware: Bool
    ) throws -> StoredKeyRecord {
        guard try record(for: keyID) == nil else {
            throw CryptoVaultError.keyAlreadyExists
        }

        let tag = wrappingKeyTag(for: keyID)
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
                protection: protection, publicKey: publicKey, wrappedSeed: wrapped
            )

            var attributes = baseQuery(for: keyID)
            attributes[kSecValueData as String] = record.encoded
            attributes[kSecAttrAccessible as String] =
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            let status = SecItemAdd(attributes as CFDictionary, nil)
            if status == errSecDuplicateItem { throw CryptoVaultError.keyAlreadyExists }
            guard status == errSecSuccess else { throw CryptoVaultError.storageFailed }
            return record
        } catch {
            try? SecKeyWrapping.deleteKey(tag: tag)
            throw error
        }
    }

    func seed(for keyID: UInt32) throws -> Data {
        guard let record = try record(for: keyID),
              let wrappingKey = try SecKeyWrapping.loadKey(tag: wrappingKeyTag(for: keyID))
        else {
            throw CryptoVaultError.keyUnavailable
        }
        return try SecKeyWrapping.unwrap(record.wrappedSeed, with: wrappingKey)
    }

    func remove(keyID: UInt32) throws {
        let status = SecItemDelete(baseQuery(for: keyID) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw CryptoVaultError.storageFailed
        }
        try SecKeyWrapping.deleteKey(tag: wrappingKeyTag(for: keyID))
    }

    // MARK: - Names

    private func baseQuery(for keyID: UInt32) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "ed25519.\(keyID)",
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    private func wrappingKeyTag(for keyID: UInt32) -> Data {
        Data("\(service).ed25519.\(keyID).wrap".utf8)
    }
}
