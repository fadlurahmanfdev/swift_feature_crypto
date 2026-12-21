//
//  RSAKeyWrapper.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// Wraps an AES-256 key to an RSA public key with RSA-OAEP. Any party that
/// holds the public key can wrap. Only the holder of the private key can
/// unwrap, with `RSAUnwrappingKey.unwrap`.
///
/// RSA moves a key and nothing else. Encrypt the data itself with
/// `AESGCMCipher` under that key. Prefer HPKE when both parties support it, and
/// use RSA when an existing peer requires it.
///
/// ## What the library does (the flow)
///
/// - Fixes the suite: OAEP with SHA-256, MGF1 with SHA-256 and an empty label.
///   You supply no label, hash or salt.
/// - Accepts a 256-bit key only, so no user data goes through RSA.
/// - Checks the public key before use: strict DER in the encoding you name, an
///   odd modulus of 2048 to 4096 bits, and the exponent 65537.
/// - Returns exactly as many bytes as the modulus (256 for 2048 bits, 384 for
///   3072 bits). Every call wraps afresh, so two wraps of one key differ.
/// - Throws one error for every failure and never says why.
///
/// ## What your app decides (the contract)
///
/// Where the public key comes from. Take it from a registry, a pinned value or
/// another authenticated source, never from the message it protects. The
/// payload layout around the wrapped key, a version, a key ID, and the `aad`
/// you pass to `AESGCMCipher`. OAEP takes no context from this library, so bind
/// the flow label, the key ID and your identifiers through that `aad`. Which
/// modulus sizes and protection levels you accept from a peer. Use one fresh AES
/// key per message and never reuse a wrapped key.
///
/// RSA has no forward secrecy and does not authenticate the party that wraps.
/// A later leak of the private key opens every wrapped key that was recorded.
///
/// Swift cannot zero `SymmetricKey`, so keep the key in the narrowest scope.
public enum RSAKeyWrapper {
    /// Wraps `key` to `publicKey`.
    ///
    /// - Parameters:
    ///   - key: A 256-bit key, for example from `AESGCMCipher.generateKey()`.
    ///   - publicKey: An RSA public key in `encoding`.
    ///   - encoding: How `publicKey` is written. Every party uses the one your
    ///     app chose.
    /// - Returns: The wrapped key, as long as the modulus.
    /// - Throws: `CryptoVaultError.wrappingFailed` for every failure.
    public static func wrap(
        _ key: SymmetricKey,
        publicKey: Data,
        encoding: RSAPublicKeyEncoding
    ) throws -> Data {
        var bytes = key.withUnsafeBytes { Data($0) }
        defer { bytes.resetBytes(in: 0..<bytes.count) }

        guard let validated = RSAKeyCodec.publicKey(from: Data(publicKey), encoding: encoding),
              let wrapped = RSASuite.wrap(bytes, to: validated)
        else {
            throw CryptoVaultError.wrappingFailed
        }
        return wrapped
    }
}
