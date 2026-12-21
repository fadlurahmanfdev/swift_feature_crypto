//
//  P256Encryptor.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// Encrypts bytes to a P-256 public key. Any party that holds the public key
/// can encrypt. Only the holder of the private key can decrypt, with
/// `CryptoVaultP256.decrypt`.
///
/// Use it for a secret the Secure Enclave cannot hold itself, such as an AES
/// key, an Ed25519 seed or an RSA key. The Secure Enclave holds P-256 keys
/// only, so it holds the key and the secret is encrypted to it.
///
/// ## What the library does (the flow)
///
/// - Fixes the algorithm: ECIES on P-256 with a fresh ephemeral key per call,
///   X9.63 key derivation with SHA-256, AES-GCM. You supply no nonce and no
///   key derivation input.
/// - Returns `ephemeral public key (65) | ciphertext (n) | tag (16)` as the
///   Security framework produces it. The bytes only open on Apple platforms.
/// - Checks the public key before use: 65 bytes, uncompressed, on the curve,
///   not the point at infinity, not another curve.
/// - Throws one error for every failure and never says why.
///
/// ## What your app decides (the contract)
///
/// What the secret is, its size, and what travels with the encrypted bytes: a
/// version, a key ID, a label. The algorithm takes no context bytes, so an
/// encrypted secret is not bound to a record or a label. Bind it yourself, for
/// example through the account it is saved under, or by putting the encrypted
/// bytes inside your own authenticated envelope.
///
/// The secret is plain bytes in your memory before it is encrypted and after it
/// is decrypted. Swift cannot zero `Data` reliably, so keep it in the narrowest
/// scope.
public enum P256Encryptor {
    /// Encrypts `secret` to `publicKey`.
    ///
    /// - Parameters:
    ///   - secret: The bytes to protect, for example a 32-byte AES key.
    ///   - publicKey: A P-256 public key in SEC 1 uncompressed form (65 bytes),
    ///     as `CryptoVaultP256Info.publicKey`. Take it from a source you trust,
    ///     never from the message it protects.
    /// - Throws: `CryptoVaultError.wrappingFailed` for every failure.
    public static func encrypt(_ secret: Data, publicKey: Data) throws -> Data {
        guard let key = ECDSAKeyEncoding.publicKey(from: Data(publicKey), encoding: .x963),
              let secKey = try? SecKeyWrapping.makePublicKey(x963: key.x963Representation),
              let wrapped = try? SecKeyWrapping.wrap(secret, to: secKey)
        else {
            throw CryptoVaultError.wrappingFailed
        }
        return wrapped
    }
}
