//
//  SignedMessage.swift
//  CryptoVault
//

import Foundation

/// Builds the bytes that are signed.
///
/// Ed25519 binds no context of its own. This builder binds a label, the key
/// ID, an identifier, a challenge or message ID, a timestamp and the content,
/// so a signature for one purpose is useless in another. The recipient must
/// rebuild exactly the same bytes from its own state and verify those.
///
/// Layout (version 1, big-endian, every variable field length-prefixed):
///
///     | 0x01 | len(label) (4) | label | keyID (4)
///     | len(identifier) (4) | identifier | len(challenge) (4) | challenge
///     | timestamp (8) | len(content) (4) | content |
public enum SignedMessage {
    /// The format version, the first byte of every signed message.
    public static let formatVersion: UInt8 = SignedMessageEncoder.formatVersion

    /// The largest signed message that `Ed25519Signer.sign` accepts, in bytes.
    /// Ed25519 signs the whole message in one call. Put a digest of large data
    /// in `content` instead of the data.
    public static let maximumByteCount = 1_048_576

    /// Builds the signed message.
    ///
    /// - Parameter configuration: The fields to bind.
    /// - Returns: The exact bytes to pass to `Ed25519Signer.sign(_:keyID:)`.
    /// - Throws: `CryptoVaultError.invalidConfiguration` for an empty or
    ///   oversized label, an empty identifier or challenge, or a timestamp
    ///   before 1970. `CryptoVaultError.messageTooLarge` when the result would
    ///   be larger than `maximumByteCount`.
    public static func build(_ configuration: SignedMessageConfiguration) throws -> Data {
        let message = try ResolvedSignedMessage(configuration)
        guard SignedMessageEncoder.encodedByteCount(message) <= maximumByteCount else {
            throw CryptoVaultError.messageTooLarge
        }
        return SignedMessageEncoder.encode(message)
    }
}
