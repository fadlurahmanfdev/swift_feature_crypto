//
//  AESGCMCipher.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// AES-256-GCM encryption with a fixed, versioned payload format.
///
/// Payload layout (all integers big-endian):
///
///     | version (1) | keyID (4) | nonce (12) | ciphertext (n) | tag (16) |
///
/// The authenticated data (`aad`) is built from the version, the key ID, the
/// `label` and the caller `context`, so a payload cannot be opened under a
/// different label, context or key ID. The exact byte format is the contract
/// shared with the Android and Flutter implementations.
///
/// Use a different `label` for every flow, for example `"<app>/v1/<flow>"`.
///
/// What this type does **not** do. These are the caller's job:
///
/// - **Count messages.** Nonces are random 96-bit values. Rotate the key
///   before about 2^32 messages under one key.
/// - **One key per purpose.** Never use one key for two jobs.
/// - **Replay, ordering and sender identity.** Put a message ID or sequence
///   number in `context` and reject repeats.
/// - **Large data.** Do not encrypt a large file as one message. Chunking is
///   not part of version 1.
/// - **Store the key.** Keep it in the Keychain or wrap it with a Secure
///   Enclave key. Never hard-code it or log it.
/// - **Wipe memory.** `Data` and `SymmetricKey` cannot be zeroed reliably in
///   Swift. Keep secrets in the narrowest scope.
public struct AESGCMCipher {
    static let version: UInt8 = 0x01
    static let keyByteCount = 32
    static let nonceByteCount = 12
    static let tagByteCount = 16
    static let headerByteCount = 1 + 4
    static let minimumPayloadByteCount = headerByteCount + nonceByteCount + tagByteCount

    private let label: Data

    /// - Parameter label: UTF-8 text naming the flow and version. It must be
    ///   1 to 65535 bytes long. An empty or oversized label is a programmer
    ///   mistake and traps.
    public init(label: String) {
        let bytes = Data(label.utf8)
        precondition(
            (1...Int(UInt16.max)).contains(bytes.count),
            "CryptoVault: label must be 1 to 65535 UTF-8 bytes"
        )
        self.label = bytes
    }

    /// Generates a new random 256-bit key from the system secure random source.
    public static func generateKey() -> SymmetricKey {
        SymmetricKey(size: .bits256)
    }

    /// Encrypts `plaintext` and returns the payload.
    ///
    /// - Parameters:
    ///   - key: A 256-bit key.
    ///   - keyID: Application-chosen identifier of `key`, stored in the payload.
    ///   - context: Bytes bound to the payload, for example a record ID.
    ///     The recipient must supply the same bytes. May be empty.
    /// - Throws: `CryptoVaultError.invalidKey` if the key is not 256 bits.
    public func encrypt(
        _ plaintext: Data,
        using key: SymmetricKey,
        keyID: UInt32,
        context: Data
    ) throws -> Data {
        try encrypt(plaintext, using: key, keyID: keyID, context: context, nonce: nil)
    }

    /// Verifies and decrypts a payload produced by `encrypt`.
    ///
    /// - Parameters:
    ///   - expectedKeyID: The key ID the caller expects the payload to carry.
    ///   - context: The same bytes given to `encrypt`.
    /// - Throws: `CryptoVaultError.decryptionFailed` for every failure, with
    ///   no detail about the cause. No partial plaintext is ever returned.
    public func decrypt(
        _ payload: Data,
        using key: SymmetricKey,
        expectedKeyID: UInt32,
        context: Data
    ) throws -> Data {
        // Re-base the indices so a Data slice behaves like a fresh Data.
        let payload = Data(payload)

        // 1. Length, 2. version, 3. key ID, 4. key size.
        guard payload.count >= Self.minimumPayloadByteCount,
              payload[0] == Self.version,
              Self.keyID(in: payload) == expectedKeyID,
              key.bitCount == Self.keyByteCount * 8
        else {
            throw CryptoVaultError.decryptionFailed
        }

        // 5. Rebuild aad. Version and key ID equal the checked header values.
        let aad = makeAAD(keyID: expectedKeyID, context: context)

        // 6. Verify the tag and decrypt in one operation.
        let nonceEnd = Self.headerByteCount + Self.nonceByteCount
        let tagStart = payload.count - Self.tagByteCount
        do {
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: payload[Self.headerByteCount..<nonceEnd]),
                ciphertext: payload[nonceEnd..<tagStart],
                tag: payload[tagStart...]
            )
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw CryptoVaultError.decryptionFailed
        }
    }

    // MARK: - Internal

    /// Encrypt with an optional fixed nonce. Internal on purpose: production
    /// code never supplies a nonce. Tests use it to produce known payloads.
    func encrypt(
        _ plaintext: Data,
        using key: SymmetricKey,
        keyID: UInt32,
        context: Data,
        nonce: AES.GCM.Nonce?
    ) throws -> Data {
        guard key.bitCount == Self.keyByteCount * 8 else {
            throw CryptoVaultError.invalidKey
        }

        let aad = makeAAD(keyID: keyID, context: context)
        let box = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)

        var payload = Data(capacity: Self.minimumPayloadByteCount + plaintext.count)
        payload.append(Self.version)
        payload.append(contentsOf: Self.bigEndianBytes(of: keyID))
        payload.append(contentsOf: box.nonce)
        payload.append(box.ciphertext)
        payload.append(box.tag)
        return payload
    }

    /// `version (1) | keyID (4) | labelLength (2) | label | context`
    func makeAAD(keyID: UInt32, context: Data) -> Data {
        var aad = Data(capacity: 1 + 4 + 2 + label.count + context.count)
        aad.append(Self.version)
        aad.append(contentsOf: Self.bigEndianBytes(of: keyID))
        aad.append(contentsOf: Self.bigEndianBytes(of: UInt16(label.count)))
        aad.append(label)
        aad.append(context)
        return aad
    }

    private static func bigEndianBytes<T: FixedWidthInteger>(of value: T) -> [UInt8] {
        withUnsafeBytes(of: value.bigEndian) { Array($0) }
    }

    private static func keyID(in payload: Data) -> UInt32 {
        payload[1..<5].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    }
}
