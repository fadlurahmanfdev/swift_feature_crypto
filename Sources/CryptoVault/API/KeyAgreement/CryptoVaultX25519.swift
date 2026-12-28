//
//  CryptoVaultX25519.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// X25519 key agreement. The type holds no key: your app keeps the bytes.
///
/// ## What the library does (the flow)
///
/// Creates an X25519 key pair in memory from a secure random source.
///
/// ## What your app decides (the contract)
///
/// Which party uses which key, how each public key reaches the other party and
/// how long a pair lives. ECDH does not prove who the other party is.
public struct CryptoVaultX25519: Sendable {
    public init() {}

    /// Creates an X25519 key pair in memory. It is not saved.
    ///
    /// Swift cannot zero `Data`, so keep the private key in the narrowest
    /// scope.
    ///
    /// - Returns: The raw private key and the raw public key, 32 bytes each.
    public func generateKeyPair() -> (privateKey: Data, publicKey: Data) {
        let key = Curve25519.KeyAgreement.PrivateKey()
        return (key.rawRepresentation, key.publicKey.rawRepresentation)
    }

    /// Derives a 32-byte key from a shared secret with HKDF-SHA256, for
    /// AES-256. The shared secret is not a key, so always derive one.
    ///
    /// - Parameters:
    ///   - sharedSecret: The result of `sharedSecret`.
    ///   - salt: Fixed, not secret, and the same on both sides.
    ///   - info: The bytes your app builds. They pass through unchanged.
    @available(iOS 14.0, *)
    public static func deriveKey(sharedSecret: Data, salt: Data, info: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: sharedSecret),
            salt: salt,
            info: info,
            outputByteCount: 32
        )
    }

    /// Agrees between `privateKey` and `peerPublicKey`. Both parties get the
    /// same secret.
    ///
    /// - Parameters:
    ///   - privateKey: 32 bytes, from `generateKeyPair`.
    ///   - peerPublicKey: 32 bytes.
    /// - Returns: The shared secret, 32 bytes.
    /// - Throws: `keyAgreementFailed` for every failure, including an all-zero
    ///   secret, which a small-order public key produces.
    public func sharedSecret(privateKey: Data, peerPublicKey: Data) throws -> Data {
        guard let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey),
              let peerKey = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublicKey),
              let secret = try? key.sharedSecretFromKeyAgreement(with: peerKey)
        else {
            throw CryptoVaultError.keyAgreementFailed
        }
        let bytes = secret.withUnsafeBytes { Data($0) }
        // Fold every byte, so the check does not stop at the first non-zero one.
        guard bytes.reduce(0, |) != 0 else { throw CryptoVaultError.keyAgreementFailed }
        return bytes
    }
}
