//
//  KeyProtection.swift
//  CryptoVault
//

import Foundation

/// How a signing key is protected on this device.
///
/// The library reports the level. Whether to share it with the party that
/// verifies, and whether to refuse a key at a low level, is your contract. The
/// level is a claim made by the device, not proof. Key attestation is needed
/// when your policy requires proof.
public enum KeyProtection: UInt8, Sendable, Equatable {
    /// The Ed25519 seed is wrapped by a key held in software (the Keychain).
    /// Used when the device has no Secure Enclave, for example the Simulator.
    case software = 0

    /// The Ed25519 seed is wrapped by a Secure Enclave key. The Secure Enclave
    /// cannot hold an Ed25519 key, so the seed is plain bytes in app memory
    /// for the duration of one signing call. It is never stored unwrapped.
    case hardwareWrapped = 1
}
