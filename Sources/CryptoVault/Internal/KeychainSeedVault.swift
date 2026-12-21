//
//  KeychainSeedVault.swift
//  CryptoVault
//

import Foundation

/// Stores the record as a Keychain generic password item (this device only,
/// unlocked only, never synced), and wraps the seed with a `WrappingKeyVault`.
/// The service name is the only thing that tells two keys apart.
struct KeychainSeedVault: SeedVault {
    let service: String

    private var store: KeychainRecordStore {
        KeychainRecordStore(
            service: service,
            account: "ed25519",
            publicKeyByteCount: StoredKeyRecord.ed25519PublicKeyByteCount
        )
    }

    private var wrappingVault: any WrappingKeyVault {
        KeychainWrappingKeyVault(service: service, name: KeychainWrappingKeyVault.ed25519Name)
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

        let wrapping = wrappingVault
        let info = try wrapping.create(requireHardware: requireHardware, authentication: .none)

        do {
            let record = StoredKeyRecord(
                protection: info.wrappedSecretProtection,
                publicKey: publicKey,
                keyData: try wrapping.wrap(seed)
            )
            try store.add(record)
            return record
        } catch {
            try? wrapping.remove()
            throw error
        }
    }

    func seed() throws -> Data {
        guard let record = try record() else {
            throw CryptoVaultError.keyUnavailable
        }
        return try wrappingVault.unwrap(record.keyData)
    }

    func remove() throws {
        try store.delete()
        try wrappingVault.remove()
    }
}
