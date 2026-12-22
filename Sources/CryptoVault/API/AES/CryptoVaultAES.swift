//
//  CryptoVaultAES.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// AES-256-GCM encryption.
///
/// The sealed form is the standard one, the same bytes CryptoKit calls
/// `combined`:
///
///     | nonce (12) | ciphertext (n) | tag (16) |
///
/// ## What the library does (the flow)
///
/// - Makes a fresh random 96-bit nonce for every message. You never supply one.
/// - Rejects a key that is not 256 bits.
/// - Authenticates the `aad` you pass exactly as given. Decryption fails if it
///   differs by one byte.
/// - Rejects an input shorter than a nonce and a tag before it calls CryptoKit.
/// - Throws one error for every decryption failure, with no detail about why,
///   and never returns partial plaintext.
///
/// ## What your app decides (the contract)
///
/// The library adds nothing around the sealed bytes. Your app decides:
/// - the payload layout: a version byte, a key ID, a label.
/// - the `aad` bytes: a flow label, a record identifier, a message ID. Both
///   sides must build them byte for byte the same way.
/// - the replay and ordering rules.
/// - how many messages one key may seal. Nonces are random, so rotate the key
///   before about 2^32 messages. The library cannot count them for you.
/// - one key per purpose, and where the key lives. Keep it in the Keychain or
///   wrap it with a Secure Enclave key. Never hard-code it or log it.
/// - how large data is split. Do not encrypt a large file as one message.
///
/// Swift cannot zero `Data` or `SymmetricKey` reliably. Keep secrets in the
/// narrowest scope.
public enum CryptoVaultAES {
    static let keyByteCount = 32
    static let nonceByteCount = 12
    static let tagByteCount = 16

    /// The shortest valid sealed value: a nonce and a tag around an empty message.
    public static let minimumSealedByteCount = nonceByteCount + tagByteCount

    /// Generates a new random 256-bit key from the system secure random source.
    public static func generateKey() -> SymmetricKey {
        SymmetricKey(size: .bits256)
    }

    /// Encrypts `plaintext` and returns `nonce | ciphertext | tag`.
    ///
    /// - Parameters:
    ///   - key: A 256-bit key.
    ///   - aad: Bytes that are authenticated but not encrypted. Your app
    ///     chooses them. The reader must pass the same bytes. May be empty.
    /// - Throws: `CryptoVaultError.invalidKey` if the key is not 256 bits.
    public static func encrypt(
        _ plaintext: Data,
        using key: SymmetricKey,
        authenticating aad: Data = Data()
    ) throws -> Data {
        try encrypt(plaintext, using: key, authenticating: aad, nonce: nil)
    }

    /// Verifies and decrypts a value produced by `encrypt`.
    ///
    /// - Parameters:
    ///   - sealed: `nonce | ciphertext | tag`.
    ///   - aad: The same bytes given to `encrypt`.
    /// - Throws: `CryptoVaultError.decryptionFailed` for every failure, with
    ///   no detail about the cause.
    public static func decrypt(
        _ sealed: Data,
        using key: SymmetricKey,
        authenticating aad: Data = Data()
    ) throws -> Data {
        // Re-base the indices so a Data slice behaves like a fresh Data.
        let sealed = Data(sealed)

        guard sealed.count >= minimumSealedByteCount,
              key.bitCount == keyByteCount * 8
        else {
            throw CryptoVaultError.decryptionFailed
        }

        do {
            let box = try AES.GCM.SealedBox(combined: sealed)
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw CryptoVaultError.decryptionFailed
        }
    }

    // MARK: - Internal

    /// Encrypt with an optional fixed nonce. Internal on purpose: production
    /// code never supplies a nonce. Tests use it to reproduce known vectors.
    static func encrypt(
        _ plaintext: Data,
        using key: SymmetricKey,
        authenticating aad: Data,
        nonce: AES.GCM.Nonce?
    ) throws -> Data {
        guard key.bitCount == keyByteCount * 8 else {
            throw CryptoVaultError.invalidKey
        }
        let box = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
        guard let combined = box.combined else {
            // Not reachable with a 12-byte nonce, which is the only size used.
            throw CryptoVaultError.invalidKey
        }
        return combined
    }
}
