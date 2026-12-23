//
//  CryptoVaultRSAOaep.swift
//  CryptoVault
//

import Foundation
import Security

/// RSA-OAEP with SHA-256, for encryption. The type holds no key: your app
/// keeps the bytes. Use a key pair of its own, never one that signs with
/// `CryptoVaultRSAPSS`.
public struct CryptoVaultRSAOaep: Sendable {
    public init() {}

    /// Creates a 3072-bit RSA key pair in memory.
    ///
    /// Swift cannot zero `Data`, so keep the private key in the narrowest
    /// scope and encrypt it before you save it.
    ///
    /// - Returns: The private key, PKCS#1 DER, and the public key in `encoding`.
    /// - Throws: `storageFailed` if the device cannot make a 3072-bit key.
    public func generateKeyPair(encoding: CryptoVaultRSAPublicKeyEncoding = .pkcs1) throws -> (privateKey: Data, publicKey: Data) {
        let pair = try RSASuite.generateKeyPair(policy: .require3072)
        return (pair.privateKey, RSAKeyCodec.encode(pair.publicKey, as: encoding))
    }

    /// Encrypts `plaintext` to a public key written in `encoding` with RSA-OAEP, SHA-256.
    /// It needs no key of its own, so any party calls it. The plaintext must
    /// fit in the key: at most 318 bytes for a 3072-bit key.
    ///
    /// - Returns: The ciphertext, as long as the modulus (384 bytes for 3072 bits).
    /// - Throws: `encryptionFailed` for every failure.
    public static func encrypt(
        _ plaintext: Data, publicKey: Data, encoding: CryptoVaultRSAPublicKeyEncoding = .pkcs1
    ) throws -> Data {
        guard let der = RSAKeyCodec.publicKey(from: Data(publicKey), encoding: encoding),
              let key = RSASuite.publicKey(der),
              SecKeyIsAlgorithmSupported(key, .encrypt, RSASuite.encryption),
              let encrypted = SecKeyCreateEncryptedData(key, RSASuite.encryption, plaintext as CFData, nil) as Data?
        else {
            throw CryptoVaultError.encryptionFailed
        }
        return encrypted
    }

    /// Reads the public key of a PKCS#1 DER private key.
    ///
    /// - Returns: The public key in `encoding`.
    /// - Throws: `keyUnavailable` if the bytes are not an RSA private key.
    public func publicKey(privateKey: Data, encoding: CryptoVaultRSAPublicKeyEncoding = .pkcs1) throws -> Data {
        guard let key = RSASuite.privateKey(pkcs1: privateKey),
              let publicKey = RSASuite.publicKey(of: key)
        else {
            throw CryptoVaultError.keyUnavailable
        }
        return RSAKeyCodec.encode(publicKey, as: encoding)
    }

    /// Decrypts bytes made by `encrypt` with a PKCS#1 DER private key.
    ///
    /// - Throws: `decryptionFailed` for every failure.
    public func decrypt(_ encrypted: Data, privateKey: Data) throws -> Data {
        guard let key = RSASuite.privateKey(pkcs1: privateKey),
              SecKeyIsAlgorithmSupported(key, .decrypt, RSASuite.encryption),
              let plaintext = SecKeyCreateDecryptedData(key, RSASuite.encryption, Data(encrypted) as CFData, nil) as Data?
        else {
            throw CryptoVaultError.decryptionFailed
        }
        return plaintext
    }
}
