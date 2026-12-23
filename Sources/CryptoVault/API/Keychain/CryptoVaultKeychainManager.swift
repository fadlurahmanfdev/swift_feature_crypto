//
//  CryptoVaultKeychainManager.swift
//  CryptoVault
//

import Foundation
import Security

/// Keeps opaque bytes in the Keychain, one item per service and account, so it
/// never reads or deletes an item of another service. The items stay on
/// this device, are readable while it is unlocked, and never sync. It does not
/// encrypt: save a secret only after you encrypted it.
public struct CryptoVaultKeychainManager: Sendable {
    private let service: String

    /// - Parameter service: The owner of the items. An item saved under one
    ///   service is not visible under another.
    public init(service: String = "com.fadlurahmanfdev.cryptovault") {
        self.service = service
    }

    /// - Throws: `invalidConfiguration` for an empty service or account,
    ///   `keyAlreadyExists`
    ///   if the account has bytes, `storageFailed`.
    public func save(_ data: Data, account: String) throws {
        var attributes = try query(account)
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(attributes as CFDictionary, nil)
        if status == errSecDuplicateItem { throw CryptoVaultError.keyAlreadyExists }
        if status == errSecInteractionNotAllowed { throw CryptoVaultError.keyLocked }
        guard status == errSecSuccess else { throw CryptoVaultError.storageFailed }
    }

    /// - Returns: The bytes, or `nil` if the account has none.
    public func load(account: String) throws -> Data? {
        var query = try query(account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        if status == errSecInteractionNotAllowed { throw CryptoVaultError.keyLocked }
        guard status == errSecSuccess, let data = item as? Data else { throw CryptoVaultError.storageFailed }
        return data
    }

    /// A missing account is not an error.
    public func delete(account: String) throws {
        let status = SecItemDelete(try query(account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw CryptoVaultError.storageFailed }
    }

    private func query(_ account: String) throws -> [String: Any] {
        guard !service.isEmpty, !account.isEmpty else { throw CryptoVaultError.invalidConfiguration }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }
}
