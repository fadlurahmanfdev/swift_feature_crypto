//
//  CryptoVaultKeychainDataStore.swift
//  CryptoVault
//

import Foundation
import Security

/// Keeps opaque bytes as Keychain generic password items, one per account.
///
/// ## What the library does (the flow)
///
/// - Stores each item for this device only and never syncs it.
/// - Never overwrites. Replacing bytes means deleting them first, or saving
///   under a new account.
/// - Throws one error per cause of the Keychain: `keyAlreadyExists`,
///   `storageFailed`.
///
/// It does not encrypt. Save a secret only after you encrypted it, for
/// example with `CryptoVaultECIES`, or use `CryptoVaultSecureEnclaveKeyStore`, which does
/// both.
///
/// ## What your app decides (the contract)
///
/// The service name, the accessibility level, the account names and what the
/// bytes mean. The usual layout is a version, a key ID and the wrapped bytes.
public struct CryptoVaultKeychainDataStore: CryptoVaultSecureDataStore {
    private let service: String
    private let accessibility: CryptoVaultDataAccessibility

    /// - Parameters:
    ///   - service: The Keychain service name. It must not be empty and must
    ///     not exceed 128 bytes.
    ///   - accessibility: When the items can be read.
    /// - Throws: `CryptoVaultError.invalidConfiguration`.
    public init(service: String, accessibility: CryptoVaultDataAccessibility) throws {
        guard (1...ResolvedEd25519Configuration.maximumServiceByteCount).contains(service.utf8.count) else {
            throw CryptoVaultError.invalidConfiguration
        }
        self.service = service
        self.accessibility = accessibility
    }

    public func save(_ data: Data, account: String) throws {
        try checkAccount(account)
        var attributes = baseQuery(account)
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] = accessibility.attribute
        let status = SecItemAdd(attributes as CFDictionary, nil)
        if status == errSecDuplicateItem { throw CryptoVaultError.keyAlreadyExists }
        guard status == errSecSuccess else { throw CryptoVaultError.storageFailed }
    }

    public func load(account: String) throws -> Data? {
        try checkAccount(account)
        var query = baseQuery(account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw CryptoVaultError.storageFailed
        }
        return data
    }

    public func delete(account: String) throws {
        try checkAccount(account)
        let status = SecItemDelete(baseQuery(account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw CryptoVaultError.storageFailed
        }
    }

    private func checkAccount(_ account: String) throws {
        guard !account.isEmpty else { throw CryptoVaultError.invalidConfiguration }
    }

    private func baseQuery(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }
}
