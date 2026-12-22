//
//  CryptoVaultECIESInfo.swift
//  CryptoVault
//

import Foundation

/// The public facts about an encryption key. The private key is never part of
/// this type.
public struct CryptoVaultECIESInfo: Sendable, Equatable {
    /// The P-256 public key in SEC 1 uncompressed form (65 bytes, first byte
    /// `0x04`). Any party that holds it can encrypt a secret with `CryptoVaultECIES`.
    public let publicKey: Data

    /// How the key is protected on this device: `.hardware` when it
    /// lives in the Secure Enclave, `.software` otherwise. A secret encrypted to
    /// a `.hardware` key is protected at rest by the chip.
    public let protection: CryptoVaultKeyProtection

    init(publicKey: Data, protection: CryptoVaultKeyProtection) {
        self.publicKey = publicKey
        self.protection = protection
    }

    /// The level to record for a secret this key protects.
    var wrappedSecretProtection: CryptoVaultKeyProtection {
        protection == .hardware ? .hardwareWrapped : .software
    }
}
