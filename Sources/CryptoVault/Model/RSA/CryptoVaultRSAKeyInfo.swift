//
//  CryptoVaultRSAKeyInfo.swift
//  CryptoVault
//

import Foundation

/// The public facts about an RSA key. Give the public key, the size and the
/// protection level to the party that wraps to the key or verifies with it.
/// The private key is never part of this type.
///
/// The library has no key ID. Whether a key has one, how wide it is and how it
/// travels to the other party is your contract.
public struct CryptoVaultRSAKeyInfo: Sendable, Equatable {
    /// The public key in `CryptoVaultRSAConfiguration.publicKeyEncoding`.
    public let publicKey: Data

    /// The real size of the modulus in bits. It is 3072, or 2048 when
    /// `CryptoVaultRSAModulusPolicy.allow2048Fallback` was needed. Report it to the other
    /// party, so that it can enforce its own policy.
    public let modulusBitCount: Int

    /// How the private key is protected on this device: `.hardwareWrapped`
    /// when a Secure Enclave key wraps it, `.software` otherwise. The Secure
    /// Enclave cannot hold an RSA key, so the level is never `.hardware`.
    public let protection: CryptoVaultKeyProtection

    init(publicKey: Data, modulusBitCount: Int, protection: CryptoVaultKeyProtection) {
        self.publicKey = publicKey
        self.modulusBitCount = modulusBitCount
        self.protection = protection
    }
}
