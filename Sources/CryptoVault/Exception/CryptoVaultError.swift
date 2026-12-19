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
    // MARK: AES-GCM

    /// The AES key is not exactly 256 bits. Thrown by `encrypt` only: it is a
    /// programmer mistake, not a data failure.
    case invalidKey

    /// Decryption failed. This is the only error `AESGCMCipher.decrypt`
    /// throws. It does not say why: a short payload, an unknown version, a
    /// wrong key ID, a wrong key, a wrong label or context, and a changed byte
    /// all look the same to the caller.
    case decryptionFailed

    // MARK: Shared

    /// A configuration or a message field is invalid: for example an empty
    /// label, an empty service name, or an empty identifier.
    case invalidConfiguration

    // MARK: Ed25519

    /// The message is larger than `SignedMessage.maximumByteCount`. Sign a
    /// digest of large data and put the digest in the signed message.
    case messageTooLarge

    /// A key with this key ID already exists. A key is never overwritten
    /// silently: delete it first, which makes the next key a new enrollment.
    case keyAlreadyExists

    /// The key does not exist, or it can no longer be used because its
    /// wrapping key was lost or invalidated (reinstall, restore, device
    /// change). The private key is unrecoverable: create a new key and
    /// register its public key again.
    case keyUnavailable

    /// `requireHardware` is set, and this device cannot create a Secure
    /// Enclave key (for example the Simulator).
    case hardwareUnavailable

    /// Signing failed, or the signature did not pass the own-signature check.
    case signingFailed

    /// The Keychain or the Security framework refused to store or delete the
    /// key material.
    case storageFailed
}
