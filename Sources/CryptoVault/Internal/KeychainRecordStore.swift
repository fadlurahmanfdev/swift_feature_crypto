//
//  KeychainRecordStore.swift
//  CryptoVault
//

import Foundation
import Security

/// Keeps one `StoredKeyRecord` as a Keychain generic password item (this
/// device only, unlocked only, never synced). The service and the account name
/// are the only things that tell two records apart. Shared by the Ed25519 and
/// the ECDSA vaults.
struct KeychainRecordStore: Sendable {
    let service: String
    let account: String
    let publicKeyByteCount: Int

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
        guard let record = StoredKeyRecord(encoded: data, publicKeyByteCount: publicKeyByteCount) else {
            throw CryptoVaultError.keyUnavailable
        }
        return record
    }

    /// Adds the item. Never overwrites.
    func add(_ record: StoredKeyRecord) throws {
        var attributes = baseQuery()
        attributes[kSecValueData as String] = record.encoded
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(attributes as CFDictionary, nil)
        if status == errSecDuplicateItem { throw CryptoVaultError.keyAlreadyExists }
        guard status == errSecSuccess else { throw CryptoVaultError.storageFailed }
    }

    /// A missing item is not an error.
    func delete() throws {
        let status = SecItemDelete(baseQuery() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw CryptoVaultError.storageFailed
        }
    }

    private func baseQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }
}
