//
//  KeychainRecordStore.swift
//  CryptoVault
//

import Foundation

/// Keeps one `StoredKeyRecord` through a `CryptoVaultKeychainDataStore` (this device
/// only, unlocked only, never synced). The service and the account name are the
/// only things that tell two records apart. Shared by the Ed25519 and the ECDSA
/// vaults. It only adds the record encoding on top of the store.
struct KeychainRecordStore: Sendable {
    let service: String
    let account: String
    let publicKeyByteCount: Int

    func record() throws -> StoredKeyRecord? {
        guard let data = try items().load(account: account) else { return nil }
        guard let record = StoredKeyRecord(encoded: data, publicKeyByteCount: publicKeyByteCount) else {
            throw CryptoVaultError.keyUnavailable
        }
        return record
    }

    /// Adds the item. Never overwrites.
    func add(_ record: StoredKeyRecord) throws {
        try items().save(record.encoded, account: account)
    }

    /// A missing item is not an error.
    func delete() throws {
        try items().delete(account: account)
    }

    private func items() throws -> CryptoVaultKeychainDataStore {
        try CryptoVaultKeychainDataStore(service: service, accessibility: .whenUnlockedThisDeviceOnly)
    }
}
