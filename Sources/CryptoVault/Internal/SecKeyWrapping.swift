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
    static func makeKey(
        tag: Data?,
        hardware: Bool,
        authentication: CryptoVaultUserAuthentication = .none
    ) throws -> SecKey {
        var privateAttributes: [String: Any] = [:]

        if hardware {
            var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
            switch authentication {
            case .none: break
            case .userPresence: flags.insert(.userPresence)
            case .biometryCurrentSet: flags.insert(.biometryCurrentSet)
            }
            var error: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                flags,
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
        if status == errSecInteractionNotAllowed { throw CryptoVaultError.keyLocked }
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

    /// The public facts of a wrapping key. A key that lives in the Secure
    /// Enclave reports the enclave token ID in its attributes.
    static func info(of privateKey: SecKey) throws -> CryptoVaultECIESInfo {
        guard let publicKey = SecKeyCopyPublicKey(privateKey),
              let x963 = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
              let attributes = SecKeyCopyAttributes(privateKey) as? [String: Any]
        else {
            throw CryptoVaultError.storageFailed
        }
        let tokenID = attributes[kSecAttrTokenID as String] as? String
        let isHardware = tokenID == (kSecAttrTokenIDSecureEnclave as String)
        return CryptoVaultECIESInfo(publicKey: x963, protection: isHardware ? .hardware : .software)
    }

    /// Builds a public SecKey from a validated SEC 1 uncompressed point.
    static func makePublicKey(x963: Data) throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 256,
        ]
        guard let key = SecKeyCreateWithData(x963 as CFData, attributes as CFDictionary, nil) else {
            throw CryptoVaultError.storageFailed
        }
        return key
    }

    static func wrap(_ seed: Data, with privateKey: SecKey) throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw CryptoVaultError.storageFailed
        }
        return try wrap(seed, to: publicKey)
    }

    static func wrap(_ seed: Data, to publicKey: SecKey) throws -> Data {
        guard SecKeyIsAlgorithmSupported(publicKey, .encrypt, algorithm) else {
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

    /// `true` when the user cancelled or failed the authentication prompt. The
    /// Security framework reports it in its own domain or as an `LAError`
    /// (-1 failed, -2 user cancel, -3 fallback, -4 system cancel).
    static func isAuthenticationFailure(_ error: CFError?) -> Bool {
        guard let error else { return false }
        let code = CFErrorGetCode(error)
        if CFErrorGetDomain(error) as String == "com.apple.LocalAuthentication" {
            return (-4 ... -1).contains(code)
        }
        return code == Int(errSecUserCanceled) || code == Int(errSecAuthFailed)
    }

    /// The error for a failed private key operation: the user did not pass the
    /// prompt, the device is locked, or `otherwise`.
    static func failure(_ error: CFError?, otherwise: CryptoVaultError) -> CryptoVaultError {
        if isAuthenticationFailure(error) { return .userAuthenticationFailed }
        if let error, CFErrorGetCode(error) == Int(errSecInteractionNotAllowed) { return .keyLocked }
        return otherwise
    }

    /// The key exists here, so a failure does not mean it is lost.
    static func unwrap(_ wrapped: Data, with privateKey: SecKey) throws -> Data {
        guard SecKeyIsAlgorithmSupported(privateKey, .decrypt, algorithm) else {
            throw CryptoVaultError.decryptionFailed
        }
        var error: Unmanaged<CFError>?
        guard let seed = SecKeyCreateDecryptedData(
            privateKey, algorithm, wrapped as CFData, &error
        ) else {
            throw failure(error?.takeRetainedValue(), otherwise: .decryptionFailed)
        }
        return seed as Data
    }
}
