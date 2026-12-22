//
//  CryptoVaultECDHPublicKeyEncoding.swift
//  CryptoVault
//

import Foundation

/// How a P-256 public key is written down when the library returns it. Your
/// app picks one, and every party uses it. A peer public key passed to
/// `agree(with:)` may be in either form.
public enum CryptoVaultECDHPublicKeyEncoding: Sendable, Equatable {
    /// SEC 1 uncompressed point: 65 bytes, the first one `0x04`. CryptoKit
    /// calls it `x963Representation`.
    case x963

    /// X.509 SubjectPublicKeyInfo in DER: 91 bytes, a fixed 26-byte header
    /// followed by the 65-byte point. Android's `PublicKey.getEncoded()`,
    /// Java, OpenSSL and WebCrypto's `spki` use it. CryptoKit calls it
    /// `derRepresentation`.
    case subjectPublicKeyInfo

    /// The size of a public key in this form.
    public var byteCount: Int {
        switch self {
        case .x963: return 65
        case .subjectPublicKeyInfo: return 91
        }
    }
}
