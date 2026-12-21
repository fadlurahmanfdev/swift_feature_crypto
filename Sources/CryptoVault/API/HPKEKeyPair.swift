//
//  HPKEKeyPair.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// A new X25519 key pair for opening HPKE messages. Any party uses it the
/// same way: create a pair, give `publicKey` to the party that seals to you
/// with `HPKECipher.seal(_:to:info:aad:)`, then call `open(_:info:aad:)` with
/// what it sends back.
///
/// ```swift
/// let pair = HPKEKeyPair()
/// // send pair.publicKey, receive sealed
/// let message = try pair.open(sealed, info: info, aad: aad)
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
///
/// ## What your app decides (the contract)
///
/// The library does not know which party you are. Your app decides:
/// - which party plays which role, and what the roles are called.
/// - how `publicKey` reaches the other party, and how each party proves who it
///   is. Base mode authenticates nobody.
/// - the `info` and `aad` bytes, and the payload around the sealed bytes. See
///   `HPKECipher`.
/// - replay protection, for example a single-use challenge, and the business
///   check that runs after a message opens.
/// - how long you keep the pair in memory when the exchange has two steps. A
///   pair that never opens should be dropped.
///
/// The same type serves a one-time key and a key you hold until the other
/// party answers. It lives in memory only and cannot be stored, so a restart
/// ends the exchange and the parties start a new one.
///
/// Swift cannot zero a private key reliably. Keep the pair in the narrowest
/// scope you can.
@available(iOS 17.0, macOS 14.0, *)
public final class HPKEKeyPair: @unchecked Sendable {
    /// The size of an X25519 public key.
    public static let publicKeyByteCount = 32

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

    /// Opens a value produced by `HPKECipher.seal`. This ends the life of the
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
              sealed.count >= HPKECipher.minimumSealedByteCount,
              let plaintext = try? HPKESuite.open(sealed, with: key, info: info, aad: aad)
        else {
            throw CryptoVaultError.decryptionFailed
        }
        return plaintext
    }
}
