//
//  RSAConfiguration.swift
//  CryptoVault
//

import Foundation

/// How an RSA public key is written down. Your app picks one, and every party
/// uses it.
public enum CryptoVaultRSAPublicKeyEncoding: Sendable, Equatable {
    /// PKCS#1 `RSAPublicKey` in DER: a sequence of the modulus and the public
    /// exponent.
    case pkcs1

    /// X.509 SubjectPublicKeyInfo in DER, with the `rsaEncryption` identifier.
    /// This is the form Java, OpenSSL and most servers read.
    case subjectPublicKeyInfo
}

/// Which modulus sizes key generation may use. The library always tries 3072
/// bits first and never goes below 2048 bits.
public enum CryptoVaultRSAModulusPolicy: Sendable, Equatable {
    /// Creating a key fails with `CryptoVaultError.storageFailed` when the
    /// device cannot make a 3072-bit key.
    case require3072

    /// A 2048-bit key is created when a 3072-bit key cannot be made. The size
    /// that was reached is in `CryptoVaultRSAKeyInfo.modulusBitCount`.
    case allow2048Fallback
}
