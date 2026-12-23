//
//  RSASuite.swift
//  CryptoVault
//

import Foundation
import Security

/// The one suite the library speaks, and the only file that calls the Security
/// framework's RSA operations. CryptoKit has no RSA.
///
/// Key transport is RSA-OAEP with SHA-256, MGF1 with SHA-256 and an empty
/// label. Signatures are RSA-PSS with SHA-256, MGF1 with SHA-256 and a 32-byte
/// salt. The two Security constants use these parameters, and they are not
/// named in Apple's documentation. `CryptoVaultRSATests` pins them against
/// OpenSSL: a ciphertext made with MGF1 SHA-1 does not open, and a signature
/// with a salt of 20 or 0 bytes does not verify.
enum RSASuite {
    static let encryption = SecKeyAlgorithm.rsaEncryptionOAEPSHA256
    static let signature = SecKeyAlgorithm.rsaSignatureMessagePSSSHA256

    /// The size of every generated key.
    static let generatedModulusBitCount = 3072

    /// Makes one RSA key of the given size, or `nil`.
    typealias Generator = (Int) -> SecKey?

    static let securityGenerator: Generator = { bitCount in
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: bitCount,
        ]
        return SecKeyCreateRandomKey(attributes as CFDictionary, nil)
    }

    // MARK: - Keys

    /// Creates a 3072-bit key pair in memory only. A key whose real size is not
    /// 3072 bits is not used.
    ///
    /// - Returns: The PKCS#1 private key, which the caller wipes, and the
    ///   validated public key.
    static func generateKeyPair(
        using generator: Generator = securityGenerator
    ) throws -> (privateKey: Data, publicKey: RSAPublicKeyDER) {
        guard let key = generator(generatedModulusBitCount),
              let publicSecKey = SecKeyCopyPublicKey(key),
              var privateDER = SecKeyCopyExternalRepresentation(key, nil) as Data?
        else {
            throw CryptoVaultError.storageFailed
        }
        guard let publicDER = SecKeyCopyExternalRepresentation(publicSecKey, nil) as Data?,
              let publicKey = RSAKeyCodec.publicKey(from: publicDER, encoding: .pkcs1),
              publicKey.modulusBitCount == generatedModulusBitCount
        else {
            privateDER.resetBytes(in: 0..<privateDER.count)
            throw CryptoVaultError.storageFailed
        }
        return (privateDER, publicKey)
    }

    /// `nil` also for a key outside the public key rules: 2048 to 4096 bits and
    /// the exponent 65537.
    static func privateKey(pkcs1: Data) -> SecKey? {
        guard let key = key(pkcs1, keyClass: kSecAttrKeyClassPrivate),
              publicKey(of: key) != nil
        else {
            return nil
        }
        return key
    }

    static func publicKey(_ key: RSAPublicKeyDER) -> SecKey? {
        Self.key(key.pkcs1, keyClass: kSecAttrKeyClassPublic)
    }

    private static func key(_ pkcs1: Data, keyClass: CFString) -> SecKey? {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: keyClass,
        ]
        return SecKeyCreateWithData(pkcs1 as CFData, attributes as CFDictionary, nil)
    }

    /// The public half of a private key, as a validated key.
    static func publicKey(of privateKey: SecKey) -> RSAPublicKeyDER? {
        guard let publicSecKey = SecKeyCopyPublicKey(privateKey),
              let der = SecKeyCopyExternalRepresentation(publicSecKey, nil) as Data?
        else {
            return nil
        }
        return RSAKeyCodec.publicKey(from: der, encoding: .pkcs1)
    }

    // MARK: - Signatures

    static func sign(_ message: Data, with privateKey: SecKey) -> Data? {
        guard SecKeyIsAlgorithmSupported(privateKey, .sign, signature) else { return nil }
        return SecKeyCreateSignature(privateKey, signature, message as CFData, nil) as Data?
    }

    /// The profile every party applies: the signature is as long as the
    /// modulus, and Security checks PSS with the fixed parameters.
    static func isValid(signature value: Data, message: Data, publicKey: RSAPublicKeyDER) -> Bool {
        guard value.count == publicKey.modulusByteCount,
              let key = Self.publicKey(publicKey),
              SecKeyIsAlgorithmSupported(key, .verify, signature)
        else {
            return false
        }
        return SecKeyVerifySignature(key, signature, message as CFData, value as CFData, nil)
    }
}
