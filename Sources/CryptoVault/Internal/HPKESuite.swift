//
//  HPKESuite.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// The one suite the library speaks, and the only file that calls CryptoKit's
/// HPKE types. CryptoKit names the two halves of HPKE `Sender` and `Recipient`,
/// so those words appear here as its identifiers and nowhere else.
///
/// Base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM
/// (RFC 9180 identifiers 0x0020, 0x0001, 0x0002).
///
/// CryptoKit throws on an all-zero or small-order X25519 point, on both the
/// sealing and the opening side, so the library adds no check of its own.
/// `HPKECipherTests` pins that behavior.
@available(iOS 17.0, macOS 14.0, *)
enum HPKESuite {
    static let ciphersuite = HPKE.Ciphersuite(
        kem: .Curve25519_HKDF_SHA256,
        kdf: .HKDF_SHA256,
        aead: .AES_GCM_256
    )

    /// Size of the encapsulated key for this suite.
    static let encapsulatedKeyByteCount = 32

    /// Size of the AES-GCM tag.
    static let tagByteCount = 16

    /// A new context for every call, so `enc` and the nonce are never reused.
    static func seal(
        _ plaintext: Data,
        to publicKey: Curve25519.KeyAgreement.PublicKey,
        info: Data,
        aad: Data
    ) throws -> Data {
        var context = try HPKE.Sender(recipientKey: publicKey, ciphersuite: ciphersuite, info: info)
        let ciphertext = try context.seal(plaintext, authenticating: aad)
        return context.encapsulatedKey + ciphertext
    }

    /// `sealed` is `enc | ciphertext | tag` with indices starting at zero.
    static func open(
        _ sealed: Data,
        with privateKey: Curve25519.KeyAgreement.PrivateKey,
        info: Data,
        aad: Data
    ) throws -> Data {
        var context = try HPKE.Recipient(
            privateKey: privateKey,
            ciphersuite: ciphersuite,
            info: info,
            encapsulatedKey: sealed.prefix(encapsulatedKeyByteCount)
        )
        return try context.open(sealed.dropFirst(encapsulatedKeyByteCount), authenticating: aad)
    }
}
