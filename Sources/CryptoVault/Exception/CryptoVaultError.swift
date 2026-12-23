//
//  CryptoVaultError.swift
//  CryptoVault
//

import Foundation

/// Errors thrown by CryptoVault.
///
/// Failures of untrusted input (a payload to decrypt) carry no detail on
/// purpose: one case covers every cause, so a caller cannot learn which check
/// failed. Failures of the caller's own key operations are separate cases,
/// because the caller must act on them (for example re-register a lost key).
public enum CryptoVaultError: Error, Equatable {
    // MARK: Encryption

    /// The AES key is not 256 bits. Thrown by `CryptoVaultAES.encrypt` only.
    case invalidKey

    /// `CryptoVaultHPKE.seal` or `CryptoVaultRSAOaep.encrypt` failed, for example
    /// for a bad public key or a plaintext that is too long.
    case encryptionFailed

    /// Decryption failed. `CryptoVaultAES`, `CryptoVaultHPKE`, `CryptoVaultECIES`
    /// and `CryptoVaultRSAOaep` throw it with no detail: a wrong key, wrong
    /// context bytes and a changed byte look the same.
    case decryptionFailed

    /// `CryptoVaultECIES.encrypt(_:publicKey:)` failed.
    case wrappingFailed

    // MARK: Signing and key agreement

    /// Signing failed.
    case signingFailed

    /// The signature did not verify. It gives no detail about why.
    case verificationFailed

    /// The key agreement failed, for example for a bad peer public key.
    case keyAgreementFailed

    // MARK: Keys and storage

    /// An empty tag, service or account.
    case invalidConfiguration

    /// A key already has this tag, or the Keychain account already has bytes.
    /// Nothing is overwritten: delete first.
    case keyAlreadyExists

    /// No key has this tag, for example after a reinstall or a device change.
    /// The private key is unrecoverable: create a new key and register its
    /// public key again. RSA throws it for bytes that are not a private key.
    case keyUnavailable

    /// The key or the item cannot be read while the device is locked. It is
    /// intact: try again after the user unlocks.
    case keyLocked

    /// This device has no Secure Enclave (for example some Simulators), or it
    /// cannot create the key.
    case hardwareUnavailable

    /// The user cancelled or failed the prompt that a
    /// `CryptoVaultUserAuthentication` level asks for. The key is intact: ask
    /// again.
    case userAuthenticationFailed

    /// The Keychain or the Security framework failed, or an RSA key could not be
    /// generated.
    case storageFailed
}
