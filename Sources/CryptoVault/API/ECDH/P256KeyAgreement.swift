//
//  P256KeyAgreement.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// The result of one P-256 key agreement. It holds the shared secret and
/// turns it into keys. It is returned by `P256KeyPair.agree(with:)` and
/// `P256AgreementKey.agree(with:)`, and both parties reach the same keys.
///
/// ## What the library does (the flow)
///
/// - Derives each key with HKDF-SHA256 from the shared secret, the `salt` and
///   the `info` you pass. Each call returns 32 bytes as a `SymmetricKey`, the
///   size `AESGCMCipher` needs.
/// - Passes `salt` and `info` to HKDF unchanged.
///
/// ## What your app decides (the contract)
///
/// - The `salt` and the `info` bytes: a label, both public keys, the
///   identifiers, a challenge and the purpose of the key. Put the public keys
///   in `info` in the SEC 1 uncompressed form (65 bytes), in an order both
///   parties build the same way. One purpose per key, so a key never does two
///   jobs.
/// - How many messages one derived key may seal, and when a new exchange
///   starts.
///
/// Swift cannot zero a `SharedSecret` or a `SymmetricKey`. Derive the keys
/// you need and release the agreement early.
public struct P256KeyAgreement {
    /// The size of a derived key in bytes.
    public static let derivedKeyByteCount = 32

    private let sharedSecret: SharedSecret

    init(sharedSecret: SharedSecret) {
        self.sharedSecret = sharedSecret
    }

    /// Derives a 32-byte key with HKDF-SHA256.
    ///
    /// - Parameters:
    ///   - salt: Fixed, not secret, and the same on both sides.
    ///   - info: The bytes your app builds. They pass through unchanged.
    public func deriveKey(salt: Data, info: Data) -> SymmetricKey {
        sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: info,
            outputByteCount: Self.derivedKeyByteCount
        )
    }

    /// Checks the peer public key and agrees. Shared by the software pair and
    /// the stored key, so both run the same checks.
    static func agree(using key: some P256AgreementPrivateKey, with peerPublicKey: Data) throws -> P256KeyAgreement {
        // Re-base the indices so a Data slice behaves like a fresh Data.
        let peerPublicKey = Data(peerPublicKey)

        // An uncompressed SEC 1 point only. CryptoKit then rejects a point that
        // is not on the curve, and the point at infinity has no such form.
        guard peerPublicKey.count == P256KeyPair.publicKeyByteCount,
              peerPublicKey.first == 0x04,
              let peer = try? P256.KeyAgreement.PublicKey(x963Representation: peerPublicKey),
              let secret = try? key.sharedSecretFromKeyAgreement(with: peer)
        else {
            throw CryptoVaultError.keyAgreementFailed
        }
        return P256KeyAgreement(sharedSecret: secret)
    }
}

/// A P-256 private key that can agree. A software key and a Secure Enclave
/// key both satisfy it, so the code does not care which one it holds.
protocol P256AgreementPrivateKey {
    var publicKey: P256.KeyAgreement.PublicKey { get }
    func sharedSecretFromKeyAgreement(with publicKeyShare: P256.KeyAgreement.PublicKey) throws -> SharedSecret
}

extension P256.KeyAgreement.PrivateKey: P256AgreementPrivateKey {}
extension SecureEnclave.P256.KeyAgreement.PrivateKey: P256AgreementPrivateKey {}
