//
//  CryptoVaultX25519.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// A new X25519 key pair for one key agreement. Either party of an exchange
/// uses it the same way: create a pair, give `publicKey` to the other party,
/// then call `agree(with:)` with the other party's public key.
///
/// ```swift
/// let pair = CryptoVaultX25519()
/// // send pair.publicKey, receive peerPublicKey
/// let key = try pair.agree(with: peerPublicKey).deriveKey(salt: salt, info: info)
/// ```
///
/// ## What the library does (the flow)
///
/// - Creates the pair from a secure random source. The private key is never
///   exposed, so it cannot be stored or reused outside this object.
/// - Runs one agreement. The private key is dropped on the first call to
///   `agree(with:)`, whether it succeeds or fails, and any later call throws.
///   Two calls at the same time cannot both pass.
/// - Rejects a peer public key that is not exactly 32 bytes or that CryptoKit
///   cannot decode.
/// - Rejects an all-zero shared secret, which is what a small-order public key
///   produces. The check does not stop at the first non-zero byte.
/// - Throws one error for every failure, with no detail about the cause.
///
/// ## What your app decides (the contract)
///
/// The library does not know which party you are. Your app decides:
/// - which party plays which role, and what the roles are called.
/// - how `publicKey` reaches the peer, and how you get the peer's key from an
///   authenticated source. Never take it from the message it protects.
/// - how each side proves who it is. Key agreement authenticates nobody.
/// - how long you keep the pair in memory between steps, when the exchange has
///   two steps. A pair that is never used for agreement should be dropped.
///
/// The same type serves a one-time key and a key you hold until the peer
/// answers. It lives in memory only and cannot be stored, so a restart ends the
/// exchange and the parties start a new one.
///
/// Swift cannot zero a private key reliably. Keep the pair in the narrowest
/// scope you can.
public final class CryptoVaultX25519: @unchecked Sendable {
    /// The size of an X25519 public key.
    public static let publicKeyByteCount = 32

    /// The raw 32-byte public key. Give it to the other party. It is also the
    /// form to use when you put a public key into `info`.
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

    /// Agrees on a shared secret with the other party. This ends the life of
    /// the private key: a pair agrees once.
    ///
    /// - Parameter peerPublicKey: The other party's raw 32-byte X25519 public key.
    /// - Returns: The agreement, from which you derive keys.
    /// - Throws: `CryptoVaultError.keyAgreementFailed` for every failure,
    ///   including a pair that has already agreed.
    public func agree(with peerPublicKey: Data) throws -> CryptoVaultX25519Agreement {
        lock.lock()
        let key = privateKey
        privateKey = nil
        lock.unlock()

        // Re-base the indices so a Data slice behaves like a fresh Data.
        let peerPublicKey = Data(peerPublicKey)

        guard let key,
              peerPublicKey.count == Self.publicKeyByteCount,
              let peer = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublicKey),
              let secret = try? key.sharedSecretFromKeyAgreement(with: peer)
        else {
            throw CryptoVaultError.keyAgreementFailed
        }

        // OR every byte together so the loop never exits early.
        let isAllZero = secret.withUnsafeBytes { bytes in
            bytes.reduce(UInt8(0)) { $0 | $1 } == 0
        }
        guard !isAllZero else {
            throw CryptoVaultError.keyAgreementFailed
        }
        return CryptoVaultX25519Agreement(sharedSecret: secret)
    }
}
