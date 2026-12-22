//
//  P256PublicKeyCodec.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// Writes and reads the two forms of a P-256 public key. The SPKI header is
/// a constant, so adding or stripping it needs no ASN.1 parser, and any other
/// byte in its place is refused.
enum P256PublicKeyCodec {
    /// SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING } up to
    /// the first byte of the point.
    static let spkiHeader = Data([
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ])

    /// `x963` is a 65-byte point from CryptoKit or from a stored record.
    static func encode(x963: Data, as encoding: CryptoVaultECDHPublicKeyEncoding) -> Data {
        switch encoding {
        case .x963: return x963
        case .subjectPublicKeyInfo: return spkiHeader + x963
        }
    }

    /// `nil` for a wrong length, a wrong header, a first byte other than
    /// `0x04` or a point that is not on the curve.
    static func publicKey(from data: Data) -> P256.KeyAgreement.PublicKey? {
        // Re-base the indices so a Data slice behaves like a fresh Data.
        let data = Data(data)
        let point: Data
        switch data.count {
        case CryptoVaultECDHPublicKeyEncoding.x963.byteCount:
            point = data
        case CryptoVaultECDHPublicKeyEncoding.subjectPublicKeyInfo.byteCount where data.prefix(spkiHeader.count) == spkiHeader:
            point = Data(data.dropFirst(spkiHeader.count))
        default:
            return nil
        }
        guard point.first == 0x04 else { return nil }
        return try? P256.KeyAgreement.PublicKey(x963Representation: point)
    }
}
