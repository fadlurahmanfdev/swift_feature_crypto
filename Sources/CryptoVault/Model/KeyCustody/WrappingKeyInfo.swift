//
//  WrappingKeyInfo.swift
//  CryptoVault
//

import Foundation

/// The public facts about a wrapping key. The private key is never part of
/// this type.
public struct WrappingKeyInfo: Sendable, Equatable {
    /// The P-256 public key in SEC 1 uncompressed form (65 bytes, first byte
    /// `0x04`). Any party that holds it can wrap a secret with `KeyWrapper`.
    public let publicKey: Data

    /// How the wrapping key is protected on this device: `.hardware` when it
    /// lives in the Secure Enclave, `.software` otherwise. A secret wrapped by
    /// a `.hardware` key is protected at rest by the chip.
    public let protection: KeyProtection

    init(publicKey: Data, protection: KeyProtection) {
        self.publicKey = publicKey
        self.protection = protection
    }

    /// The level to record for a secret this key wraps.
    var wrappedSecretProtection: KeyProtection {
        protection == .hardware ? .hardwareWrapped : .software
    }
}
