//
//  RSAVerifier.swift
//  CryptoVault
//

import Foundation

/// Checks an RSA-PSS signature. Any party that holds a public key can call it,
/// including the party that also signs with `RSASigner`.
///
/// ## What the library does (the flow)
///
/// - Fixes the suite: PSS with SHA-256, MGF1 with SHA-256 and a 32-byte salt.
///   The salt length is not read from the signature. A signature made with
///   another salt length, and a PKCS#1 v1.5 signature, do not verify. There is
///   no v1.5 path.
/// - Checks the public key before use: strict DER in the encoding you name, an
///   odd modulus of 2048 to 4096 bits, and the exponent 65537.
/// - Rejects a signature whose length is not the length of the modulus.
/// - Verifies exactly the bytes you pass. It reads and parses nothing.
/// - Applies the same profile that `RSASigner` applies to its own signatures,
///   so every party accepts and rejects the same inputs.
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
/// - Which key sizes and protection levels you accept, and which key may sign
///   what. A valid signature grants no permission.
///
/// PSS is randomized, so two signatures of one message differ and both verify.
/// Never use signature bytes as a message ID or a deduplication key.
public enum RSAVerifier {
    /// Verifies `signature` over `message` with `publicKey`.
    ///
    /// - Parameters:
    ///   - signature: The RSA-PSS signature, as long as the modulus.
    ///   - message: The exact bytes that were signed.
    ///   - publicKey: An RSA public key in `encoding`.
    ///   - encoding: How `publicKey` is written. Every party uses the one your
    ///     app chose.
    /// - Throws: `CryptoVaultError.verificationFailed` for every failure.
    public static func verify(
        _ signature: Data,
        for message: Data,
        publicKey: Data,
        encoding: RSAPublicKeyEncoding
    ) throws {
        // Re-base the indices so a Data slice behaves like a fresh Data.
        guard let validated = RSAKeyCodec.publicKey(from: Data(publicKey), encoding: encoding),
              RSASuite.isValid(signature: Data(signature), message: Data(message), publicKey: validated)
        else {
            throw CryptoVaultError.verificationFailed
        }
    }
}
