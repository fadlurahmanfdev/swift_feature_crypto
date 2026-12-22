//
//  KeychainRSAKeyVault.swift
//  CryptoVault
//

import Foundation

/// Stores the record as a Keychain generic password item (this device only,
/// unlocked only, never synced), and wraps the private key with a P-256
/// `WrappingKeyVault`. The service tells two keys apart, and the purpose tells
/// the signing key from the unwrapping key, so one RSA key never does both
/// jobs. The Secure Enclave cannot hold an RSA key, so the wrapping key is the
/// only part that can live there.
struct KeychainRSAKeyVault: RSAKeyVault {
    /// The account and the wrapping key name of each purpose are fixed. The
    /// wrapping key tag is `<service>.<name>.wrap`, and renaming one would
    /// orphan every key already installed.
    enum Purpose: Sendable {
        case signing
        case unwrapping

        var name: String {
            switch self {
            case .signing: return "rsa-signing"
            case .unwrapping: return "rsa-unwrapping"
            }
        }
    }

    let service: String
    let purpose: Purpose

    private var wrappingVault: any WrappingKeyVault {
        KeychainWrappingKeyVault(service: service, name: purpose.name)
    }

    private func items() throws -> CryptoVaultKeychainDataStore {
        try CryptoVaultKeychainDataStore(service: service, accessibility: .whenUnlockedThisDeviceOnly)
    }

    func record() throws -> StoredRSAKeyRecord? {
        guard let data = try items().load(account: purpose.name) else { return nil }
        guard let record = StoredRSAKeyRecord(encoded: data) else {
            throw CryptoVaultError.keyUnavailable
        }
        return record
    }

    func create(
        privateKey: Data,
        publicKey: Data,
        requireHardware: Bool,
        authentication: CryptoVaultUserAuthentication
    ) throws -> StoredRSAKeyRecord {
        guard try record() == nil else {
            throw CryptoVaultError.keyAlreadyExists
        }

        let wrapping = wrappingVault
        let info = try wrapping.create(requireHardware: requireHardware, authentication: authentication)

        do {
            let record = StoredRSAKeyRecord(
                protection: info.wrappedSecretProtection,
                publicKey: publicKey,
                keyData: try wrapping.wrap(privateKey)
            )
            try items().save(record.encoded, account: purpose.name)
            return record
        } catch {
            try? wrapping.remove()
            throw error
        }
    }

    func privateKey() throws -> Data {
        guard let record = try record() else {
            throw CryptoVaultError.keyUnavailable
        }
        return try wrappingVault.unwrap(record.keyData)
    }

    func remove() throws {
        try items().delete(account: purpose.name)
        try wrappingVault.remove()
    }
}
