//
//  CryptoVaultEd25519V2.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// Ed25519 keys. The type holds no key: your app keeps the bytes.
public struct CryptoVaultEd25519V2: Sendable {
    public init() {}

    /// Creates an Ed25519 key pair.
    ///
    /// Swift cannot zero `Data`, so keep the private key in the narrowest
    /// scope and encrypt it before you save it.
    ///
    /// - Returns: The raw private key (the 32-byte seed) and the raw public key
    ///   (32 bytes).
    public func generateKeyPair() -> (privateKey: Data, publicKey: Data) {
        let key = Curve25519.Signing.PrivateKey()
        return (key.rawRepresentation, key.publicKey.rawRepresentation)
    }

    /// Signs `message` with a raw 32-byte private key.
    ///
    /// - Returns: The 64-byte signature.
    /// - Throws: `signingFailed` if the private key is not 32 bytes.
    public func sign(_ message: Data, privateKey: Data) throws -> Data {
        guard let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: privateKey) else {
            throw CryptoVaultError.signingFailed
        }
        do {
            return try key.signature(for: message)
        } catch {
            throw CryptoVaultError.signingFailed
        }
    }

    /// Verifies `signature` over `message` with a raw 32-byte public key. It
    /// needs no key of its own, so any party calls it.
    ///
    /// - Throws: `verificationFailed` for every failure.
    public static func verify(_ signature: Data, for message: Data, publicKey: Data) throws {
        guard Ed25519Verification.isValid(
            signature: Data(signature), message: Data(message), publicKey: Data(publicKey)
        ) else {
            throw CryptoVaultError.verificationFailed
        }
    }
}
