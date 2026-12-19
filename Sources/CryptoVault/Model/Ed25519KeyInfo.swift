//
//  Ed25519KeyInfo.swift
//  CryptoVault
//

import Foundation

/// The public facts about a signing key. Send these to the recipient at
/// enrollment. The private key is never part of this type.
public struct Ed25519KeyInfo: Sendable, Equatable {
    /// The key ID the key was created with. It names the key in the signer's
    /// storage. Whether and how it travels to the recipient is your contract.
    public let keyID: UInt32

    /// The raw 32-byte Ed25519 public key.
    public let publicKey: Data

    /// How the private key is protected on this device.
    public let protection: KeyProtection

    init(keyID: UInt32, publicKey: Data, protection: KeyProtection) {
        self.keyID = keyID
        self.publicKey = publicKey
        self.protection = protection
    }
}
