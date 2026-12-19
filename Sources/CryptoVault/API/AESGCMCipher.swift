//
//  AESGCMCipher.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// AES-256-GCM encryption. It does the cryptography and nothing else.
///
/// The sealed form is the standard one, the same bytes CryptoKit calls
/// `combined`:
///
///     | nonce (12) | ciphertext (n) | tag (16) |
///
/// **What it does for you.**
/// - A fresh random 96-bit nonce for every message, made by CryptoKit. You
///   never supply one.
/// - The `aad` you pass is authenticated exactly as given. Decryption fails if
///   it differs by one byte.
/// - Every decryption failure is the same error, with no detail about why.
///   No partial plaintext is ever returned.
///
/// **What it does not do.** Everything around the sealed bytes is your
/// contract, not the library's: a version byte, a key ID, a label, what goes
/// into `aad`, replay and ordering rules. Build them in your own app.
///
/// **Your job, not the library's.**
/// - **Count messages.** Nonces are random. Rotate the key before about 2^32
///   messages under one key.
/// - **One key per purpose.** Never use one key for two jobs.
/// - **Large data.** Do not encrypt a large file as one message.
/// - **Store the key.** Keep it in the Keychain or wrap it with a Secure
///   Enclave key. Never hard-code it or log it.
/// - **Wipe memory.** `Data` and `SymmetricKey` cannot be zeroed reliably in
///   Swift. Keep secrets in the narrowest scope.
public enum AESGCMCipher {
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
    ///   - aad: Bytes that are authenticated but not encrypted. The reader
    ///     must pass the same bytes. May be empty.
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
