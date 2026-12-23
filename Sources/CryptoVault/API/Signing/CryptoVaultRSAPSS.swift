//
//  CryptoVaultRSAPSS.swift
//  CryptoVault
//

import Foundation
import Security

/// RSA-PSS with SHA-256, for signing. The type holds no key: your app keeps
/// the bytes. Use a key pair of its own, never one that decrypts with
/// `CryptoVaultRSAOaep`.
public struct CryptoVaultRSAPSS: Sendable {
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

    /// Signs `message` with a PKCS#1 DER private key, with RSA-PSS, SHA-256.
    ///
    /// - Returns: The signature, as long as the modulus.
    /// - Throws: `signingFailed` for every failure.
    public func sign(_ message: Data, privateKey: Data) throws -> Data {
        guard let key = RSASuite.privateKey(pkcs1: privateKey),
              let signature = RSASuite.sign(message, with: key)
        else {
            throw CryptoVaultError.signingFailed
        }
        return signature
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

    /// Verifies `signature` over `message` with a public key written in
    /// `encoding`. It
    /// needs no key of its own, so any party calls it.
    ///
    /// - Throws: `verificationFailed` for every failure.
    public static func verify(
        _ signature: Data, for message: Data, publicKey: Data, encoding: CryptoVaultRSAPublicKeyEncoding = .pkcs1
    ) throws {
        guard let der = RSAKeyCodec.publicKey(from: Data(publicKey), encoding: encoding),
              RSASuite.isValid(signature: Data(signature), message: Data(message), publicKey: der)
        else {
            throw CryptoVaultError.verificationFailed
        }
    }
}
