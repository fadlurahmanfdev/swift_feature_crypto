//
//  P256KeyPair.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// A one-time P-256 key pair for key agreement. Any party of an exchange uses
/// it the same way: create a pair, give `publicKey` to the other party, then
/// call `agree(with:)` with the other party's public key. A party that needs a
/// key which survives a restart and lives in the Secure Enclave uses
/// `P256AgreementKey` instead.
///
/// ## What the library does (the flow)
///
/// - Creates the pair from a secure random source. The private key is never
///   exposed.
/// - Runs one agreement. The private key is dropped on the first call to
///   `agree(with:)`, whether it succeeds or not, so a pair agrees once.
/// - Rejects a peer public key that is not a point on the P-256 curve, in the
///   65-byte SEC 1 form or the 91-byte SubjectPublicKeyInfo form.
/// - Throws `CryptoVaultError.keyAgreementFailed` for every failure, so a
///   caller cannot learn which check failed.
///
/// ## What your app decides (the contract)
///
/// - Which form `publicKey` takes (`P256PublicKeyEncoding`), the same for every
///   party.
/// - How `publicKey` reaches the other party, and how each party gets the
///   other's key from an authenticated source. Key agreement authenticates
///   nobody.
/// - Who creates a pair, when, and when it expires. The pair lives in memory
///   only, so a restart ends the exchange.
/// - The salt, the `info` and the purpose of each derived key, see
///   `P256KeyAgreement`.
///
/// Swift cannot zero a private key reliably. Keep the pair in the narrowest
/// scope you can.
public final class P256KeyPair: @unchecked Sendable {
    /// The public key in the form you asked for. Give it to the other party.
    /// It is also the form to use when you put a public key into `info`.
    public let publicKey: Data

    private let lock = NSLock()
    private var privateKey: P256.KeyAgreement.PrivateKey?

    /// Creates a new key pair.
    ///
    /// - Parameter publicKeyEncoding: The form of `publicKey`.
    public convenience init(publicKeyEncoding: P256PublicKeyEncoding) {
        self.init(privateKey: P256.KeyAgreement.PrivateKey(), publicKeyEncoding: publicKeyEncoding)
    }

    /// Internal on purpose: production code never supplies the private key.
    /// Tests use it to reproduce known vectors.
    init(privateKey: P256.KeyAgreement.PrivateKey, publicKeyEncoding: P256PublicKeyEncoding) {
        self.publicKey = P256PublicKeyCodec.encode(x963: privateKey.publicKey.x963Representation, as: publicKeyEncoding)
        self.privateKey = privateKey
    }

    /// Agrees on a shared secret with the other party. This ends the life of
    /// the private key: a pair agrees once.
    ///
    /// - Parameter peerPublicKey: The other party's public key, 65 bytes (SEC 1
    ///   uncompressed) or 91 bytes (SubjectPublicKeyInfo).
    /// - Returns: The agreement, from which you derive keys.
    /// - Throws: `CryptoVaultError.keyAgreementFailed` for every failure,
    ///   including a pair that has already agreed.
    public func agree(with peerPublicKey: Data) throws -> P256KeyAgreement {
        lock.lock()
        let key = privateKey
        privateKey = nil
        lock.unlock()

        guard let key else { throw CryptoVaultError.keyAgreementFailed }
        return try P256KeyAgreement.agree(using: key, with: peerPublicKey)
    }
}
