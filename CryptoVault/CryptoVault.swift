//
//  CryptoVault.swift
//  CryptoVault
//
//  Created by Taufik Fadlurahman Fajari on 30/10/26.
//

import Foundation
import CryptoKit

public final class CryptoVault {
    public init() {
        
    }
    public func generateSecureEnclaveKey() throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
        guard SecureEnclave.isAvailable else {
            throw KeyError.secureEnclaveUnavailable
        }
        
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage],
            &error,
        ) else {
            throw error!.takeRetainedValue()
        }
        
        let privateKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        return privateKey
    }
    
    public func saveKeyInsideKeyChain(_ data: Data) throws {
        let query: [String : Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: "se-p256-key",
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        
        let status = SecItemAdd(query as CFDictionary, nil)
        
        guard status == errSecSuccess else {
            throw KeyError.keychain(status)
        }
    }
    
    public func generateDataEncryptionKey() -> SymmetricKey {
        let key = SymmetricKey(size: .bits256)
        return key
    }
    
    public func encrypt(
        plainText: Data,
        privateKey: SecureEnclave.P256.KeyAgreement.PrivateKey,
        dataEncryptionKey: SymmetricKey
    ) throws -> Data {
        let recipientPublic = privateKey.publicKey
        
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let ephemeralPublic = ephemeral.publicKey
        
        let secret = try ephemeral.sharedSecretFromKeyAgreement(with: recipientPublic)
        
        let aesKey = secret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: ephemeralPublic.x963Representation + recipientPublic.x963Representation,
            sharedInfo: Data("com.myapp.pii.v1".utf8),
            outputByteCount: 32
        )
        
        let sealed = try AES.GCM.seal(plainText, using: aesKey)
        guard let combined = sealed.combined else { throw KeyError.invalidData }
        
        return ephemeralPublic.x963Representation + combined
    }
    
    public func decrypt(
        encryptedData: Data,
        privateKey: SecureEnclave.P256.KeyAgreement.PrivateKey
    ) throws -> Data {

        // 1. Validate encrypted payload
        let ephemeralPublicKeySize = 65
        let wrappedDEKSize = 60

        let minimumSize = ephemeralPublicKeySize + wrappedDEKSize + 28

        guard encryptedData.count >= minimumSize else {
            throw KeyError.invalidData
        }

        // 2. Extract ephemeral public key
        let ephemeralPublicData = encryptedData.prefix(
            ephemeralPublicKeySize
        )

        let ephemeralPublic = try P256.KeyAgreement.PublicKey(
            x963Representation: Data(ephemeralPublicData)
        )

        
        let wrappedDEKStart = ephemeralPublicKeySize
        let wrappedDEKEnd = wrappedDEKStart + wrappedDEKSize

        let wrappedDEKData = encryptedData.subdata(
            in: wrappedDEKStart..<wrappedDEKEnd
        )
        
        let encryptedPlainText = encryptedData.suffix(
            from: wrappedDEKEnd
        )

        let secret = try privateKey.sharedSecretFromKeyAgreement(
            with: ephemeralPublic
        )

        let wrappingKey = secret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: Data(ephemeralPublicData) + privateKey.publicKey.x963Representation,
            sharedInfo: Data("com.myapp.pii.v1".utf8),
            outputByteCount: 32
        )

        // 7. Reconstruct wrapped DEK
        let wrappedDEK = try AES.GCM.SealedBox(
            combined: wrappedDEKData
        )

        // 8. Decrypt DEK using wrapping key
        let dekData = try AES.GCM.open(
            wrappedDEK,
            using: wrappingKey
        )

        // 9. Reconstruct original DEK
        let dataEncryptionKey = SymmetricKey(
            data: dekData
        )

        // 10. Reconstruct encrypted plaintext
        let encryptedBox = try AES.GCM.SealedBox(
            combined: Data(encryptedPlainText)
        )

        // 11. Decrypt plaintext using original DEK
        let plainText = try AES.GCM.open(
            encryptedBox,
            using: dataEncryptionKey
        )

        return plainText
    }
}
