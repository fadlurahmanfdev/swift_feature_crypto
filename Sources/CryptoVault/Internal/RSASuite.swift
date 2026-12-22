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
/// named in Apple's documentation. `RSAVectorTests` pins them against
/// OpenSSL: a ciphertext made with MGF1 SHA-1 does not open, and a signature
/// with a salt of 20 or 0 bytes does not verify.
enum RSASuite {
    static let encryption = SecKeyAlgorithm.rsaEncryptionOAEPSHA256
    static let signature = SecKeyAlgorithm.rsaSignatureMessagePSSSHA256

    /// The only secret RSA wraps: an AES-256 key.
    static let symmetricKeyByteCount = 32

    /// The size every key generation tries first, and the only fallback.
    static let preferredModulusBitCount = 3072
    static let fallbackModulusBitCount = 2048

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

    /// Creates a key pair in memory only. Tries 3072 bits first. Under
    /// `allow2048Fallback` it tries 2048 bits when that fails. A key whose real
    /// size is not the size asked for is not used.
    ///
    /// - Returns: The PKCS#1 private key, which the caller wipes, and the
    ///   validated public key.
    static func generateKeyPair(
        policy: CryptoVaultRSAModulusPolicy,
        using generator: Generator = securityGenerator
    ) throws -> (privateKey: Data, publicKey: RSAPublicKeyDER) {
        let sizes = policy == .allow2048Fallback
            ? [preferredModulusBitCount, fallbackModulusBitCount]
            : [preferredModulusBitCount]

        for bitCount in sizes {
            guard let key = generator(bitCount),
                  let publicSecKey = SecKeyCopyPublicKey(key),
                  var privateDER = SecKeyCopyExternalRepresentation(key, nil) as Data?
            else {
                continue
            }
            guard let publicDER = SecKeyCopyExternalRepresentation(publicSecKey, nil) as Data?,
                  let publicKey = RSAKeyCodec.publicKey(from: publicDER, encoding: .pkcs1),
                  publicKey.modulusBitCount == bitCount
            else {
                privateDER.resetBytes(in: 0..<privateDER.count)
                continue
            }
            return (privateDER, publicKey)
        }
        throw CryptoVaultError.storageFailed
    }

    static func privateKey(pkcs1: Data) -> SecKey? {
        key(pkcs1, keyClass: kSecAttrKeyClassPrivate)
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

    // MARK: - Key transport

    /// Wraps a 32-byte key. The output is as long as the modulus.
    static func wrap(_ secret: Data, to publicKey: RSAPublicKeyDER) -> Data? {
        guard secret.count == symmetricKeyByteCount,
              let key = Self.publicKey(publicKey),
              SecKeyIsAlgorithmSupported(key, .encrypt, encryption),
              let wrapped = SecKeyCreateEncryptedData(key, encryption, secret as CFData, nil) as Data?,
              wrapped.count == publicKey.modulusByteCount
        else {
            return nil
        }
        return wrapped
    }

    /// Unwraps a 32-byte key. Every failure is `nil`, with no detail.
    static func unwrap(_ wrapped: Data, with privateKey: SecKey, modulusByteCount: Int) -> Data? {
        guard wrapped.count == modulusByteCount,
              SecKeyIsAlgorithmSupported(privateKey, .decrypt, encryption),
              var secret = SecKeyCreateDecryptedData(privateKey, encryption, wrapped as CFData, nil) as Data?
        else {
            return nil
        }
        guard secret.count == symmetricKeyByteCount else {
            secret.resetBytes(in: 0..<secret.count)
            return nil
        }
        return secret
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

    // MARK: - Provisioning

    /// Generates a key pair and hands it to the vault, which wraps and stores
    /// it. Shared by the signing key and the unwrapping key, which differ only
    /// in the vault they use.
    static func provision(
        into vault: any RSAKeyVault,
        configuration: ResolvedRSAKeyConfiguration
    ) throws -> StoredRSAKeyRecord {
        guard try vault.record() == nil else {
            throw CryptoVaultError.keyAlreadyExists
        }
        var pair = try generateKeyPair(policy: configuration.modulus)
        defer { pair.privateKey.resetBytes(in: 0..<pair.privateKey.count) }
        return try vault.create(
            privateKey: pair.privateKey,
            publicKey: pair.publicKey.pkcs1,
            requireHardware: configuration.requireHardware,
            authentication: configuration.userAuthentication
        )
    }

    /// The public facts of a stored key, in the configured encoding.
    static func info(
        for record: StoredRSAKeyRecord,
        encoding: CryptoVaultRSAPublicKeyEncoding
    ) throws -> CryptoVaultRSAKeyInfo {
        guard let publicKey = RSAKeyCodec.publicKey(from: record.publicKey, encoding: .pkcs1) else {
            throw CryptoVaultError.keyUnavailable
        }
        return CryptoVaultRSAKeyInfo(
            publicKey: RSAKeyCodec.encode(publicKey, as: encoding),
            modulusBitCount: publicKey.modulusBitCount,
            protection: record.protection
        )
    }

    /// Loads the private key from the vault and checks that it belongs to the
    /// stored public key. A mismatch means the record is not trustworthy, so
    /// the key counts as lost.
    static func loadPrivateKey(
        from vault: any RSAKeyVault,
        record: StoredRSAKeyRecord
    ) throws -> SecKey {
        var der = try vault.privateKey()
        defer { der.resetBytes(in: 0..<der.count) }

        guard let key = privateKey(pkcs1: der),
              publicKey(of: key)?.pkcs1 == record.publicKey
        else {
            throw CryptoVaultError.keyUnavailable
        }
        return key
    }
}
