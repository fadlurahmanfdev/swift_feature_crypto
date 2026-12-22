//
//  CryptoVaultEd25519KeyInfo.swift
//  CryptoVault
//

import Foundation

/// The public facts about a signing key. Give these to the party that verifies
/// at enrollment. The private key is never part of this type.
///
/// The library has no key ID. Whether a key has one, how wide it is and how it
/// travels to the party that verifies is your contract.
public struct CryptoVaultEd25519KeyInfo: Sendable, Equatable {
    /// The raw 32-byte Ed25519 public key.
    public let publicKey: Data

    /// How the private key is protected on this device.
    public let protection: CryptoVaultKeyProtection

    init(publicKey: Data, protection: CryptoVaultKeyProtection) {
        self.publicKey = publicKey
        self.protection = protection
    }
}
