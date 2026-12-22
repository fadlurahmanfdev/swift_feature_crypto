//
//  CryptoVaultKeyProtection.swift
//  CryptoVault
//

import Foundation

/// How a signing key or a wrapping key is protected on this device.
///
/// The library reports the level. Whether to share it with the party that
/// verifies, and whether to refuse a key at a low level, is your contract. The
/// level is a claim made by the device, not proof. Key attestation is needed
/// when your policy requires proof.
public enum CryptoVaultKeyProtection: UInt8, Sendable, Equatable {
    /// The private key is wrapped by a key held in software (the Keychain).
    /// Used when the device has no Secure Enclave, for example the Simulator.
    case software = 0

    /// The private key is wrapped by a Secure Enclave key. Used for key types
    /// the Secure Enclave cannot hold, such as Ed25519. The private key is
    /// plain bytes in app memory for the duration of one signing call. It is
    /// never stored unwrapped.
    case hardwareWrapped = 1

    /// The private key was created inside the Secure Enclave and never leaves
    /// it. Used for ECDSA P-256, the one signing key type the Secure Enclave
    /// holds. Signing happens inside the chip.
    case hardware = 2
}
