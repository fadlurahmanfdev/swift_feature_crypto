//
//  P256AgreementKeyInfo.swift
//  CryptoVault
//

import Foundation

/// The public facts about a P-256 agreement key. Give the public key to the
/// other party. The private key is never part of this type.
///
/// The library has no key ID. Whether a key has one, how wide it is and how it
/// travels to the other party is your contract.
public struct P256AgreementKeyInfo: Sendable, Equatable {
    /// The public key in the form of the configuration: 65 bytes (SEC 1
    /// uncompressed, the first byte `0x04`) or 91 bytes (SubjectPublicKeyInfo).
    public let publicKey: Data

    /// How the private key is protected on this device.
    public let protection: KeyProtection

    init(publicKey: Data, protection: KeyProtection) {
        self.publicKey = publicKey
        self.protection = protection
    }
}
