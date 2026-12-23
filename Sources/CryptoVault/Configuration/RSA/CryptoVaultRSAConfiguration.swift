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
