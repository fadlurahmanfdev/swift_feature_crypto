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

    func record() throws -> StoredKeyRecord? {
        var query = baseQuery()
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
                protection: protection, publicKey: publicKey, wrappedSeed: wrapped
            )

            var attributes = baseQuery()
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

    func seed() throws -> Data {
        guard let record = try record(),
              let wrappingKey = try SecKeyWrapping.loadKey(tag: wrappingKeyTag)
        else {
            throw CryptoVaultError.keyUnavailable
        }
        return try SecKeyWrapping.unwrap(record.wrappedSeed, with: wrappingKey)
    }

    func remove() throws {
        let status = SecItemDelete(baseQuery() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw CryptoVaultError.storageFailed
        }
        try SecKeyWrapping.deleteKey(tag: wrappingKeyTag)
    }

    // MARK: - Names

    private func baseQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "ed25519",
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    private var wrappingKeyTag: Data {
        Data("\(service).ed25519.wrap".utf8)
    }
}
