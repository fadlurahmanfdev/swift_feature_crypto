//
//  ECDSAVerifier.swift
//  CryptoVault
//

import Foundation

/// Checks an ECDSA P-256 signature with SHA-256. Any party that holds a public
/// key can call it, including the party that also signs with `ECDSASigner`.
///
/// ## What the library does (the flow)
///
/// - Fixes the curve (P-256) and the hash (SHA-256). The message is hashed
///   once, inside the check.
/// - Decodes the signature in the encoding you name. A raw signature must be
///   exactly 64 bytes. A DER signature must be strict DER: BER forms, trailing
///   bytes, negative integers and padded integers are rejected.
/// - Rejects a signature where `r` or `s` is 0 or not below the group order.
/// - Applies your twin policy. Under `requireLowS` a signature with a high `s`
///   is rejected, and a signature with a low `s` is accepted.
/// - Decodes and validates the public key in the encoding you name: it must be
///   on the P-256 curve, not the point at infinity, with in-range coordinates.
///   A compressed point, another curve and trailing bytes are rejected.
/// - Verifies exactly the bytes you pass. It reads and parses nothing.
/// - Applies the same profile that `ECDSASigner` applies to its own
///   signatures, so every party accepts and rejects the same inputs.
/// - Throws one error for every failure, with no detail about the cause.
///
/// ## What your app decides (the contract)
///
/// - The public key encoding, the signature encoding and the twin policy, in
///   `ECDSAFormat`. There is no default, and the format never comes from the
///   message.
/// - Where the public key comes from: a registry or another authenticated
///   source, never the message it protects.
/// - The layout of the signed bytes and the label per flow. Rebuild them from
///   your own state, then verify. Do not act on the content before this call
///   succeeds.
/// - The freshness window, the challenge and the replay rule. A valid
///   signature proves only that the key holder signed these bytes.
/// - Which key may sign what. A valid signature grants no permission.
/// - Never use signature bytes as a message ID or a deduplication key. A
///   signature has a twin that verifies as well.
public enum ECDSAVerifier {
    /// Verifies `signature` over `message` with `publicKey`.
    ///
    /// - Parameters:
    ///   - signature: The signature in `format.signature`.
    ///   - message: The exact bytes that were signed.
    ///   - publicKey: The public key in `format.publicKey`.
    ///   - format: The encodings and the twin policy your app agreed on.
    /// - Throws: `CryptoVaultError.verificationFailed` for every failure.
    public static func verify(
        _ signature: Data,
        for message: Data,
        publicKey: Data,
        format: ECDSAFormat
    ) throws {
        guard ECDSAVerification.isValid(
            signature: signature, message: message, publicKey: publicKey, format: format
        ) else {
            throw CryptoVaultError.verificationFailed
        }
    }
}
