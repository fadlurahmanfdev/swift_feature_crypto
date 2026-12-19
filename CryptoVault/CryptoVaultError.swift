//
//  CryptoVaultError.swift
//  CryptoVault
//

import Foundation

/// Errors thrown by the AES-GCM API.
public enum CryptoVaultError: Error, Equatable {
    /// The key is not exactly 256 bits. Thrown by `encrypt` only: it is a
    /// programmer mistake, not a data failure.
    case invalidKey

    /// Decryption failed. This is the only error `decrypt` throws. It does
    /// not say why: a short payload, an unknown version, a wrong key ID, a
    /// wrong key, a wrong label or context, and a changed byte all look the
    /// same to the caller.
    case decryptionFailed
}
