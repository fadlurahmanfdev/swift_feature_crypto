//
//  SecKeyWrapping.swift
//  CryptoVault
//

import CryptoKit
import Foundation
import Security

/// Wraps and unwraps a seed with an EC P-256 key, using the Security
/// framework's ECIES. The wrapping key is either a Secure Enclave key
/// (non-exportable, created inside the enclave) or a non-extractable software
/// key in the Keychain.
///
/// Wrapping needs only the public key, so it needs no user authentication.
/// Unwrapping runs inside the Secure Enclave for an enclave key.
enum SecKeyWrapping {
    /// Both sides use this one algorithm. Apple documents it for Secure
    /// Enclave keys.
    static let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM

    static var isHardwareAvailable: Bool { SecureEnclave.isAvailable }

    /// Creates a P-256 wrapping key. With a `tag` the key is stored in the
    /// Keychain, for this device only and unlocked only. Without a `tag` it
    /// lives in memory only (used by tests).
    static func makeKey(tag: Data?, hardware: Bool) throws -> SecKey {
        var privateAttributes: [String: Any] = [:]

        if hardware {
            var error: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                [.privateKeyUsage],
                &error
            ) else {
                throw CryptoVaultError.storageFailed
            }
            privateAttributes[kSecAttrAccessControl as String] = access
        } else if tag != nil {
            privateAttributes[kSecAttrAccessible as String] =
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            privateAttributes[kSecAttrIsExtractable as String] = false
        }

        if let tag {
            privateAttributes[kSecAttrIsPermanent as String] = true
            privateAttributes[kSecAttrApplicationTag as String] = tag
        }

        var attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: privateAttributes,
        ]
        if hardware {
            attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        }

        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw hardware ? CryptoVaultError.hardwareUnavailable : CryptoVaultError.storageFailed
        }
        return key
    }

    /// Finds a stored wrapping key by its tag.
    static func loadKey(tag: Data) throws -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let item else {
            throw CryptoVaultError.storageFailed
        }
        return (item as! SecKey)  // swiftlint:disable:this force_cast
    }

    /// Deletes a stored wrapping key. A missing key is not an error.
    static func deleteKey(tag: Data) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw CryptoVaultError.storageFailed
        }
    }

    static func wrap(_ seed: Data, with privateKey: SecKey) throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(privateKey),
              SecKeyIsAlgorithmSupported(publicKey, .encrypt, algorithm)
        else {
            throw CryptoVaultError.storageFailed
        }
        var error: Unmanaged<CFError>?
        guard let wrapped = SecKeyCreateEncryptedData(
            publicKey, algorithm, seed as CFData, &error
        ) else {
            throw CryptoVaultError.storageFailed
        }
        return wrapped as Data
    }

    /// Any failure here means the wrapping key is gone or can no longer be
    /// used, so the seed is unrecoverable.
    static func unwrap(_ wrapped: Data, with privateKey: SecKey) throws -> Data {
        guard SecKeyIsAlgorithmSupported(privateKey, .decrypt, algorithm) else {
            throw CryptoVaultError.keyUnavailable
        }
        var error: Unmanaged<CFError>?
        guard let seed = SecKeyCreateDecryptedData(
            privateKey, algorithm, wrapped as CFData, &error
        ) else {
            throw CryptoVaultError.keyUnavailable
        }
        return seed as Data
    }
}
