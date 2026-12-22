//
//  CryptoVaultX25519Agreement.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// The result of an X25519 agreement. It holds the shared secret and turns it
/// into keys with HKDF-SHA256. Get one from `CryptoVaultX25519.agree(with:)`.
///
/// ## What the library does (the flow)
///
/// - Derives each key with HKDF-SHA256 and returns 32 bytes as a
///   `SymmetricKey`, ready for `CryptoVaultAES`. The shared secret is never
///   returned and never used as a key.
/// - Passes `salt` and `info` to HKDF exactly as given. The library adds no
///   label and builds no layout.
///
/// ## What your app decides (the contract)
///
/// - The salt value: fixed, not secret, the same on both sides.
/// - The `info` layout. The skill's usual layout is the label, both public
///   keys in a fixed role order, the identifier, the challenge and a purpose,
///   each field length-prefixed. Both parties build it byte for byte the same
///   way, from their own state.
/// - One purpose, and so one `info`, for every derived key. Call
///   `deriveKey(salt:info:)` once per key, and never use one key for two jobs.
/// - How many messages one derived key may seal, and how long it lives. The
///   library cannot count them.
///
/// Swift cannot zero `SharedSecret` or `SymmetricKey` reliably. Derive what you
/// need and let this value go out of scope.
public struct CryptoVaultX25519Agreement {
    /// The size of every derived key: 256 bits, the AES-256 key size.
    public static let derivedKeyByteCount = 32

    private let sharedSecret: SharedSecret

    init(sharedSecret: SharedSecret) {
        self.sharedSecret = sharedSecret
    }

    /// Derives one 32-byte key with HKDF-SHA256.
    ///
    /// - Parameters:
    ///   - salt: A fixed, non-secret value. Your app chooses it. Empty means
    ///     no salt.
    ///   - info: The context bytes. Your app chooses and builds them.
    public func deriveKey(salt: Data, info: Data) -> SymmetricKey {
        sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: info,
            outputByteCount: Self.derivedKeyByteCount
        )
    }
}
