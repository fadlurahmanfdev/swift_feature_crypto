//
//  CryptoVaultHPKEV2.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// HPKE with X25519 keys. The type holds no key: your app keeps the bytes.
public struct CryptoVaultHPKEV2: Sendable {
    public init() {}

    /// Creates an X25519 key pair.
    ///
    /// Swift cannot zero `Data`, so keep the private key in the narrowest
    /// scope and encrypt it before you save it.
    ///
    /// - Returns: The raw private key and the raw public key, 32 bytes each.
    public func generateKeyPair() -> (privateKey: Data, publicKey: Data) {
        let key = Curve25519.KeyAgreement.PrivateKey()
        return (key.rawRepresentation, key.publicKey.rawRepresentation)
    }

    /// Seals `plaintext` to a raw 32-byte X25519 public key. It needs no key of
    /// its own, so any party calls it. A fresh ephemeral key is made inside
    /// every call.
    ///
    /// - Parameters:
    ///   - info: Context bytes your app chooses. Opening needs the same bytes.
    ///   - aad: Bytes that are authenticated but not encrypted. Opening needs
    ///     the same bytes.
    /// - Returns: `enc (32) | ciphertext (n) | tag (16)`.
    /// - Throws: `encryptionFailed` for every failure.
    @available(iOS 17.0, macOS 14.0, *)
    public static func seal(_ plaintext: Data, to publicKey: Data, info: Data, aad: Data) throws -> Data {
        guard let key = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(publicKey)),
              let sealed = try? HPKESuite.seal(plaintext, to: key, info: info, aad: aad)
        else {
            throw CryptoVaultError.encryptionFailed
        }
        return sealed
    }

    /// Opens bytes made by `seal` with a raw 32-byte X25519 private key.
    ///
    /// - Parameters:
    ///   - sealed: `enc (32) | ciphertext (n) | tag (16)`.
    ///   - info: The same bytes given to `seal`.
    ///   - aad: The same bytes given to `seal`.
    /// - Returns: The plaintext.
    /// - Throws: `decryptionFailed` for every failure.
    @available(iOS 17.0, macOS 14.0, *)
    public func open(_ sealed: Data, privateKey: Data, info: Data, aad: Data) throws -> Data {
        // Re-base the indices so a Data slice behaves like a fresh Data.
        let sealed = Data(sealed)
        guard sealed.count >= HPKESuite.encapsulatedKeyByteCount + HPKESuite.tagByteCount,
              let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey),
              let plaintext = try? HPKESuite.open(sealed, with: key, info: info, aad: aad)
        else {
            throw CryptoVaultError.decryptionFailed
        }
        return plaintext
    }
}
