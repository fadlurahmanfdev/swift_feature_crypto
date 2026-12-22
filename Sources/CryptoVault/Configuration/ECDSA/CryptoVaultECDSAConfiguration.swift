//
//  CryptoVaultECDSAConfiguration.swift
//  CryptoVault
//

import Foundation

/// How a public key is written down. Your app picks one, and every party
/// uses it.
public enum CryptoVaultECDSAPublicKeyEncoding: Sendable, Equatable {
    /// SEC 1 uncompressed point: 65 bytes, the first one `0x04`.
    case x963

    /// X.509 SubjectPublicKeyInfo in DER, with the P-256 curve identifier.
    case subjectPublicKeyInfo
}

/// How a signature is written down. Your app picks one, and every party
/// uses it.
public enum CryptoVaultECDSASignatureEncoding: Sendable, Equatable {
    /// `r` then `s`, each big-endian and left-padded to 32 bytes: 64 bytes.
    case raw

    /// A strict DER sequence of two minimal positive integers.
    case der
}

/// Whether a party accepts the twin of a signature. For a valid signature
/// `(r, s)`, the pair `(r, n - s)` verifies as well.
public enum CryptoVaultECDSATwinPolicy: Sendable, Equatable {
    /// Both a signature and its twin are accepted. Never depend on a
    /// signature being unique.
    case acceptBoth

    /// Only the signature with the lower `s` (at most `(n - 1) / 2`) is
    /// accepted. `CryptoVaultECDSA` then returns lower-`s` signatures only.
    case requireLowS
}

/// The three choices that make a signature and a public key readable by
/// another party. There is no default for any of them: the curve and the hash
/// are fixed by the scheme, and these are your contract.
public struct CryptoVaultECDSAFormat: Sendable, Equatable {
    public let publicKey: CryptoVaultECDSAPublicKeyEncoding
    public let signature: CryptoVaultECDSASignatureEncoding
    public let twin: CryptoVaultECDSATwinPolicy

    public init(
        publicKey: CryptoVaultECDSAPublicKeyEncoding,
        signature: CryptoVaultECDSASignatureEncoding,
        twin: CryptoVaultECDSATwinPolicy
    ) {
        self.publicKey = publicKey
        self.signature = signature
        self.twin = twin
    }
}

/// Options for `CryptoVaultECDSA`. Your app supplies every value. The library
/// only stores and enforces them, and has no default for any of them.
public struct CryptoVaultECDSAConfiguration: Sendable, Equatable {
    /// The name of the key this value holds, and the Keychain service that
    /// keeps its items. One service holds one key. To hold more than one key,
    /// or to rotate, create one with another service. It must not be
    /// empty and must not exceed 128 bytes. An Ed25519 key and an ECDSA key
    /// can share one service name.
    public let service: String

    /// When `true`, creating a key fails with
    /// `CryptoVaultError.hardwareUnavailable` on a device without a Secure
    /// Enclave. When `false`, the library falls back to a software key wrapped
    /// by a non-extractable key and reports `CryptoVaultKeyProtection.software`.
    public let requireHardware: Bool

    /// The largest message `sign` accepts, in bytes. ECDSA signs the whole
    /// message in one call, so a limit has to exist. Sign a digest of large
    /// data instead of the data. It must be at least 1.
    public let maximumMessageByteCount: Int

    /// The encodings and the twin policy. `sign` returns signatures in this
    /// format and `keyInfo` returns the public key in it.
    public let format: CryptoVaultECDSAFormat

    public init(
        service: String,
        requireHardware: Bool,
        maximumMessageByteCount: Int,
        format: CryptoVaultECDSAFormat
    ) {
        self.service = service
        self.requireHardware = requireHardware
        self.maximumMessageByteCount = maximumMessageByteCount
        self.format = format
    }
}
