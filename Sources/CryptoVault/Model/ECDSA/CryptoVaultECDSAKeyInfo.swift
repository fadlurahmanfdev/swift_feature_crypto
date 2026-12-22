//
//  CryptoVaultECDSAKeyInfo.swift
//  CryptoVault
//

import Foundation

/// The public facts about an ECDSA P-256 signing key. Give these to the party
/// that verifies at enrollment. The private key is never part of this type.
///
/// The library has no key ID. Whether a key has one, how wide it is and how it
/// travels to the party that verifies is your contract.
public struct CryptoVaultECDSAKeyInfo: Sendable, Equatable {
    /// The public key in the encoding of `CryptoVaultECDSAFormat.publicKey`.
    public let publicKey: Data

    /// How the private key is protected on this device.
    public let protection: CryptoVaultKeyProtection

    init(publicKey: Data, protection: CryptoVaultKeyProtection) {
        self.publicKey = publicKey
        self.protection = protection
    }
}
