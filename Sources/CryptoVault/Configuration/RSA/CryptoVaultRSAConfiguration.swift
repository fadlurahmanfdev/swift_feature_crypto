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

/// Options for `CryptoVaultRSA`. Your app supplies every
/// value, because each one is policy the algorithm does not need. There are no
/// defaults.
public struct CryptoVaultRSAConfiguration: Sendable, Equatable {
    /// The name of the key, and the Keychain service that keeps its items. One
    /// service holds one signing key and one unwrapping key, in separate
    /// slots, so one RSA key never does both jobs. To hold more keys, or to
    /// rotate, use another service. It must not be empty and must not exceed
    /// 128 bytes.
    public let service: String

    /// When `true`, creating a key fails with
    /// `CryptoVaultError.hardwareUnavailable` on a device without a Secure
    /// Enclave. When `false`, the private key is wrapped by a non-extractable
    /// software key and the key reports `CryptoVaultKeyProtection.software`.
    public let requireHardware: Bool

    /// Whether each use of the private key needs the user. Any level other
    /// than `.none` needs the Secure Enclave: on a device without one,
    /// creating the key fails with `CryptoVaultError.hardwareUnavailable`.
    public let userAuthentication: CryptoVaultUserAuthentication

    /// Which modulus sizes key generation may use.
    public let modulus: CryptoVaultRSAModulusPolicy

    /// The encoding of the public key that `generateKey` and `keyInfo` return.
    public let publicKeyEncoding: CryptoVaultRSAPublicKeyEncoding

    public init(
        service: String,
        requireHardware: Bool,
        userAuthentication: CryptoVaultUserAuthentication,
        modulus: CryptoVaultRSAModulusPolicy,
        publicKeyEncoding: CryptoVaultRSAPublicKeyEncoding
    ) {
        self.service = service
        self.requireHardware = requireHardware
        self.userAuthentication = userAuthentication
        self.modulus = modulus
        self.publicKeyEncoding = publicKeyEncoding
    }
}
