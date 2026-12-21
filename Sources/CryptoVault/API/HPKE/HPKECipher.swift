//
//  HPKECipher.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// Public-key encryption with HPKE (RFC 9180): seal a message to a public key.
/// The matching half, opening, is `HPKEKeyPair.open(_:info:aad:)`. Any party
/// can use either half.
///
/// The suite is fixed: base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
/// AES-256-GCM. The sealed form is the HPKE output, with no version or label:
///
///     | enc (32) | ciphertext (n) | tag (16) |
///
/// ```swift
/// let sealed = try HPKECipher.seal(message, to: peerPublicKey, info: info, aad: aad)
/// ```
///
/// ## What the library does (the flow)
///
/// - Uses CryptoKit's HPKE with the fixed suite. It builds no scheme from raw
///   primitives.
/// - Makes a new key and a new context for every call, so `enc` and the nonce
///   are never reused.
/// - Rejects a public key that is not exactly 32 bytes, that CryptoKit cannot
///   decode, or that is a small-order point.
/// - Passes `info` and `aad` to HPKE exactly as given. It adds no label and
///   builds no layout.
/// - Throws one error for every failure, with no detail about the cause.
///
/// ## What your app decides (the contract)
///
/// The library adds nothing around the sealed bytes. Your app decides:
/// - the payload layout: a version byte, a key ID, a label. Nest the sealed
///   bytes in it unchanged.
/// - the `info` bytes, fixed for the flow (protocol label, version, flow name),
///   and the `aad` bytes, which vary per message (challenge, identifier). Both
///   parties build them byte for byte the same way, with length-prefixed
///   fields. Use a different `info` for each flow.
/// - how the other party's public key reaches you, and how each party proves
///   who it is. Base mode authenticates nobody.
/// - replay protection, for example a single-use challenge with an expiry.
/// - padding, when the message length is sensitive, and a size limit.
///
/// Swift cannot zero `Data` reliably. Keep the plaintext in the narrowest
/// scope.
@available(iOS 17.0, macOS 14.0, *)
public enum HPKECipher {
    /// The size of the encapsulated key at the front of every sealed value.
    public static let encapsulatedKeyByteCount = HPKESuite.encapsulatedKeyByteCount

    /// The shortest valid sealed value: the encapsulated key and the tag
    /// around an empty message.
    public static let minimumSealedByteCount = HPKESuite.encapsulatedKeyByteCount + HPKESuite.tagByteCount

    /// Seals `plaintext` to a public key and returns `enc | ciphertext | tag`.
    ///
    /// - Parameters:
    ///   - publicKey: The other party's raw 32-byte X25519 public key. Get it
    ///     from an authenticated source, never from the message it protects.
    ///   - info: Context bytes fixed for the flow. Your app chooses them. The
    ///     opening side must pass the same bytes. May be empty.
    ///   - aad: Bytes that are authenticated but not encrypted. Your app
    ///     chooses them. The opening side must pass the same bytes. May be empty.
    /// - Throws: `CryptoVaultError.encryptionFailed` for every failure.
    public static func seal(
        _ plaintext: Data,
        to publicKey: Data,
        info: Data,
        aad: Data = Data()
    ) throws -> Data {
        // Re-base the indices so a Data slice behaves like a fresh Data.
        let publicKey = Data(publicKey)

        guard publicKey.count == HPKEKeyPair.publicKeyByteCount,
              let key = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKey),
              let sealed = try? HPKESuite.seal(plaintext, to: key, info: info, aad: aad)
        else {
            throw CryptoVaultError.encryptionFailed
        }
        return sealed
    }
}
