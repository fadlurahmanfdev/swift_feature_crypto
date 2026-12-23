//
//  CryptoVaultUserAuthentication.swift
//  CryptoVault
//

import Foundation

/// Whether using a Secure Enclave key needs the user. The Secure Enclave
/// enforces it when the key is used, so only a hardware key can honour it.
///
/// Your app sets the level in `CryptoVaultSecureEnclaveConfiguration`. It is
/// `.none` when you set nothing.
public enum CryptoVaultUserAuthentication: Sendable, Equatable {
    /// Using the key asks for nothing.
    case none

    /// Using the key asks for Face ID, Touch ID or the device passcode.
    case userPresence

    /// Using the key asks for the biometrics enrolled at creation. A change in
    /// the enrolled biometrics invalidates the key, and a secret it wrapped is
    /// then unrecoverable.
    case biometryCurrentSet
}
