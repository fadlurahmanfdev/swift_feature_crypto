//
//  CryptoVaultHPKE.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// Public-key encryption with HPKE (RFC 9180). An instance is a new X25519
/// key pair for opening messages. `seal` is static and seals a message to a
/// public key. Any party uses either half: create a pair, give `publicKey` to
/// the party that seals to you with `seal(_:to:info:aad:)`, then call
/// `open(_:info:aad:)` with what it sends back.
///
/// The suite is fixed: base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
/// AES-256-GCM. The sealed form is the HPKE output, with no version or label:
///
///     | enc (32) | ciphertext (n) | tag (16) |
///
/// ```swift
/// let pair = CryptoVaultHPKE()
/// // send pair.publicKey, receive sealed
/// let message = try pair.open(sealed, info: info, aad: aad)
///
/// let sealed = try CryptoVaultHPKE.seal(message, to: peerPublicKey, info: info, aad: aad)
/// ```
///
/// ## What the library does (the flow)
///
/// - Creates the pair from a secure random source. The private key is never
///   exposed, so it cannot be stored or reused outside this object.
/// - Opens once. The private key is dropped on the first call to `open`,
///   whether it succeeds or fails, and any later call throws. Two calls at the
///   same time cannot both pass.
/// - Rejects an input shorter than the encapsulated key and the tag before it
///   calls CryptoKit.
/// - Passes `info` and `aad` to HPKE exactly as given. They must match the
///   bytes used to seal.
/// - Throws one error for every failure and never returns partial plaintext.
/// - Seals with CryptoKit's HPKE and the fixed suite. It builds no scheme from
///   raw primitives. `seal` makes a new key and a new context for every call,
///   so `enc` and the nonce are never reused. It rejects a public key that is
///   not exactly 32 bytes, that CryptoKit cannot decode, or that is a
///   small-order point, adds no label and builds no layout, and throws one
///   error for every failure.
///
/// ## What your app decides (the contract)
///
/// The library does not know which party you are. Your app decides:
/// - which party plays which role, and what the roles are called.
/// - how `publicKey` reaches the other party, and how each party proves who it
///   is. Base mode authenticates nobody.
/// - the `info` and `aad` bytes, and the payload around the sealed bytes. See
///   the notes on `seal` below.
/// - replay protection, for example a single-use challenge, and the business
///   check that runs after a message opens.
/// - how long you keep the pair in memory when the exchange has two steps. A
///   pair that never opens should be dropped.
///
/// The same type serves a one-time key and a key you hold until the other
/// party answers. It lives in memory only and cannot be stored, so a restart
/// ends the exchange and the parties start a new one.
///
/// The library adds nothing around the sealed bytes. For `seal`, your app also
/// decides the payload layout (a version byte, a key ID, a label; nest the
/// sealed bytes in it unchanged), how the other party's public key reaches you
/// from an authenticated source, padding when the message length is sensitive,
/// and a size limit. Use a different `info` for each flow, and build `info` and
/// `aad` byte for byte the same way on both sides, with length-prefixed fields.
///
/// Swift cannot zero a private key reliably. Keep the pair in the narrowest
/// scope you can.
@available(iOS 17.0, macOS 14.0, *)
public final class CryptoVaultHPKE: @unchecked Sendable {
    /// The size of an X25519 public key.
    public static let publicKeyByteCount = 32

    /// The size of the encapsulated key at the front of every sealed value.
    public static let encapsulatedKeyByteCount = HPKESuite.encapsulatedKeyByteCount

    /// The shortest valid sealed value: the encapsulated key and the tag
    /// around an empty message.
    public static let minimumSealedByteCount = HPKESuite.encapsulatedKeyByteCount + HPKESuite.tagByteCount

    /// The raw 32-byte public key. Give it to the other party.
    public let publicKey: Data

    private let lock = NSLock()
    private var privateKey: Curve25519.KeyAgreement.PrivateKey?

    /// Creates a new key pair.
    public convenience init() {
        self.init(privateKey: Curve25519.KeyAgreement.PrivateKey())
    }

    /// Internal on purpose: production code never supplies the private key.
    /// Tests use it to reproduce known vectors.
    init(privateKey: Curve25519.KeyAgreement.PrivateKey) {
        self.publicKey = privateKey.publicKey.rawRepresentation
        self.privateKey = privateKey
    }

    /// Opens a value produced by `CryptoVaultHPKE.seal`. This ends the life of the
    /// private key: a pair opens once.
    ///
    /// - Parameters:
    ///   - sealed: `enc | ciphertext | tag`.
    ///   - info: The same bytes given to `seal`.
    ///   - aad: The same bytes given to `seal`.
    /// - Returns: The plaintext.
    /// - Throws: `CryptoVaultError.decryptionFailed` for every failure,
    ///   including a pair that has already opened.
    public func open(_ sealed: Data, info: Data, aad: Data = Data()) throws -> Data {
        lock.lock()
        let key = privateKey
        privateKey = nil
        lock.unlock()

        // Re-base the indices so a Data slice behaves like a fresh Data.
        let sealed = Data(sealed)

        guard let key,
              sealed.count >= CryptoVaultHPKE.minimumSealedByteCount,
              let plaintext = try? HPKESuite.open(sealed, with: key, info: info, aad: aad)
        else {
            throw CryptoVaultError.decryptionFailed
        }
        return plaintext
    }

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

        guard publicKey.count == CryptoVaultHPKE.publicKeyByteCount,
              let key = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKey),
              let sealed = try? HPKESuite.seal(plaintext, to: key, info: info, aad: aad)
        else {
            throw CryptoVaultError.encryptionFailed
        }
        return sealed
    }
}
