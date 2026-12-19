//
//  CryptoVault.swift
//  CryptoVault
//
//  Created by Taufik Fadlurahman Fajari on 30/10/26.
//

import CryptoKit
import Foundation

public final class CryptoVault {
    public init() {}

    public func generateSecureEnclaveKey() throws
        -> SecureEnclave.P256.KeyAgreement.PrivateKey
    {
        guard SecureEnclave.isAvailable else {
            throw KeyError.secureEnclaveUnavailable
        }

        var error: Unmanaged<CFError>?
        guard
            let access = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                [.privateKeyUsage],
                &error,
            )
        else {
            throw error!.takeRetainedValue()
        }

        let privateKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            accessControl: access
        )
        return privateKey
    }

    public func saveKeyInsideKeyChain(
        keyIdentifier: String,
        serviceIdentifier: String,
        data: Data
    ) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceIdentifier,
            kSecAttrAccount as String: keyIdentifier,
            kSecValueData as String: data,
            kSecAttrAccessible as String:
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]

        let status = SecItemAdd(query as CFDictionary, nil)

        guard status == errSecSuccess else {
            throw KeyError.keychain(status)
        }
    }

    public func loadKeyFromKeyChain(
        keyIdentifier: String,
        serviceIdentifier: String,
    ) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceIdentifier,
            kSecAttrAccount as String: keyIdentifier,
            kSecAttrAccessible as String:
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?

        let status = SecItemCopyMatching(
            query as CFDictionary,
            &item
        )
        
        if status == errSecItemNotFound {
            return nil
        }

        guard status == errSecSuccess else {
            throw KeyError.keychain(status)
        }

        guard let data = item as? Data else {
            throw KeyError.invalidData
        }

        return data
    }

    public func deleteSecureEnclaveKey(keyIdentifier: String, serviceIdentifier: String) throws {

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceIdentifier,
            kSecAttrAccount as String: keyIdentifier
        ]

        let status = SecItemDelete(
            query as CFDictionary
        )

        guard status == errSecSuccess ||
              status == errSecItemNotFound else {
            throw KeyError.keychain(status)
        }
    }
}
