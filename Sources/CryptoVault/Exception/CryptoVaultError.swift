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

    /// Decryption failed. This is the only error `CryptoVaultAES.decrypt`,
    /// `CryptoVaultHPKE.open`, `CryptoVaultECIES.decrypt(_:privateKey:)` and the input checks of `CryptoVaultRSA.unwrap`
    /// throw. It does not say why: a short input, a wrong key, a wrong `aad` or
    /// `info`, bad padding, a wrong unwrapped length and a changed byte all look
    /// the same to the caller.
    case decryptionFailed

    // MARK: Shared

    /// A configuration is invalid: an empty or oversized service name, or a
    /// message size limit below 1.
    case invalidConfiguration

    // MARK: Signing (Ed25519, ECDSA P-256 and RSA)

    /// The message is larger than the configured `maximumMessageByteCount`
    /// (`CryptoVaultEd25519Configuration`) or the `CryptoVaultRSA` limit.
    /// Sign a digest of large data instead of the data.
    case messageTooLarge

    /// This service already holds a key of its scheme. A key is never overwritten
    /// silently: delete it first, which makes the next key a new enrollment.
    case keyAlreadyExists

    /// No key has this tag, for example after a reinstall or a device change.
    /// The private key is unrecoverable: create a new key and register its
    /// public key again. RSA throws it for bytes that are not a private key.
    case keyUnavailable

    /// The key or the item cannot be read while the device is locked. It is
    /// intact: try again after the user unlocks.
    case keyLocked

    /// `requireHardware` is set, and this device cannot create a Secure
    /// Enclave key (for example the Simulator).
    case hardwareUnavailable

    /// Signing failed, or the signature did not pass the own-signature check.
    case signingFailed

    /// The Keychain or the Security framework refused to store or delete the
    /// key material, or could not generate an RSA key of the size the modulus
    /// policy allows.
    case storageFailed

    /// The signature did not verify. This is the only error
    /// `CryptoVaultEd25519.verify`, `CryptoVaultECDSA.verify` and `CryptoVaultRSA.verify`
    /// throw. It does not say why: a wrong length, a bad encoding, a bad point,
    /// a wrong key, a twin signature refused by the policy, a public key out of
    /// range and a changed byte look the same.
    case verificationFailed

    // MARK: Key wrapping

    /// Wrapping failed. This is the only error `CryptoVaultECIES.encrypt`,
    /// and `CryptoVaultRSA.wrap` throw. It does not say why:
    /// a public key of the wrong length, a point that is not on the curve, an
    /// RSA key that is too small, too large or has another exponent, and a
    /// failure of the Security framework look the same.
    case wrappingFailed

    /// The user cancelled or failed the prompt that a `CryptoVaultUserAuthentication`
    /// level asks for. The key is intact: ask again. Do not delete the key or
    /// treat the secret as lost.
    case userAuthenticationFailed

    // MARK: X25519

    /// The key agreement failed. This is the only error
    /// `CryptoVaultX25519.sharedSecret` throws. It does not say why: a key of
    /// the wrong length, a key CryptoKit cannot decode and an all-zero shared
    /// secret look the same.
    case keyAgreementFailed

    // MARK: HPKE

    /// Sealing failed. This is the only error `CryptoVaultHPKE.seal` throws. It
    /// does not say why: a public key of the wrong length, a key CryptoKit
    /// cannot decode and a small-order key look the same.
    case encryptionFailed
}
