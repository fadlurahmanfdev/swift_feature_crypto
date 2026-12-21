//
//  Ed25519Verifier.swift
//  CryptoVault
//

import Foundation

/// Checks an Ed25519 signature. Any party that holds a public key can call it,
/// including the party that also signs with `Ed25519Signer`.
///
/// ## What the library does (the flow)
///
/// - Rejects a signature that is not 64 bytes and a public key that is not
///   32 bytes.
/// - Rejects a signature whose scalar half is not below the group order, a
///   public key that does not decode to a point, and small-order or
///   non-canonical points in the key or in the signature.
/// - Verifies exactly the bytes you pass. It reads and parses nothing.
/// - Applies the same strict profile that `Ed25519Signer` applies to its own
///   signatures, so every party accepts and rejects the same inputs.
/// - Throws one error for every failure, with no detail about the cause.
///
/// ## What your app decides (the contract)
///
/// - Where the public key comes from: a registry or another authenticated
///   source, never the message it protects.
/// - The layout of the signed bytes and the label per flow. Rebuild them from
///   your own state, then verify. Do not act on the content before this call
///   succeeds.
/// - The freshness window, the challenge and the replay rule. A valid
///   signature proves only that the key holder signed these bytes.
/// - Which key may sign what. A valid signature grants no permission.
public enum Ed25519Verifier {
    /// Verifies `signature` over `message` with `publicKey`.
    ///
    /// - Parameters:
    ///   - signature: The raw 64-byte Ed25519 signature.
    ///   - message: The exact bytes that were signed.
    ///   - publicKey: The raw 32-byte Ed25519 public key.
    /// - Throws: `CryptoVaultError.verificationFailed` for every failure.
    public static func verify(_ signature: Data, for message: Data, publicKey: Data) throws {
        // Re-base the indices so a Data slice behaves like a fresh Data.
        guard Ed25519Verification.isValid(
            signature: Data(signature), message: Data(message), publicKey: Data(publicKey)
        ) else {
            throw CryptoVaultError.verificationFailed
        }
    }
}
