//
//  SignedMessageConfiguration.swift
//  CryptoVault
//

import Foundation

/// The fields of one signed message. See `SignedMessage.build(_:)`.
public struct SignedMessageConfiguration: Sendable, Equatable {
    /// UTF-8 text naming the flow and its version, for example
    /// `"<app>/v1/<flow>"`. Use a different label per flow, so a signature for
    /// one flow is useless in another. 1 to 65535 bytes.
    public let label: String

    /// The key ID of the signing key. It must equal the key ID of the key
    /// that signs.
    public let keyID: UInt32

    /// The signer or the record the message is about, for example an account
    /// ID. A signature cannot be moved to another account or record. Not empty.
    public let identifier: Data

    /// The single-use challenge from the recipient, or a unique message ID.
    /// One signature, one use. Not empty.
    public let challenge: Data

    /// When the message was made. The recipient rejects an old timestamp.
    /// Whole seconds since 1970 are signed. It must not be before 1970.
    public let timestamp: Date

    /// The content that is acted on, or a digest of it. May be empty.
    public let content: Data

    public init(
        label: String,
        keyID: UInt32,
        identifier: Data,
        challenge: Data,
        timestamp: Date,
        content: Data = Data()
    ) {
        self.label = label
        self.keyID = keyID
        self.identifier = identifier
        self.challenge = challenge
        self.timestamp = timestamp
        self.content = content
    }
}
