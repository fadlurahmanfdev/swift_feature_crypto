//
//  ECDSAVerification.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// The strict verification profile for ECDSA P-256 with SHA-256: a strict DER
/// signature, `r` and `s` in `[1, n - 1]` and a 65-byte SEC 1 uncompressed
/// public key. A signature and its twin `(r, n - s)` both verify. It never
/// throws: every failure is `false`.
enum ECDSAVerification {
    private static let publicKeyByteCount = 65

    /// The group order `n` of P-256, 32 bytes big-endian.
    private static let groupOrder: [UInt8] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ]

    static func isValid(signature: Data, message: Data, publicKey: Data) -> Bool {
        // CryptoKit rejects BER forms, trailing bytes, negative and padded
        // integers, but it builds a signature from `r = 0` or `s = n`.
        guard publicKey.count == publicKeyByteCount, publicKey.first == 0x04,
              let key = try? P256.Signing.PublicKey(x963Representation: publicKey),
              let parsed = try? P256.Signing.ECDSASignature(derRepresentation: signature),
              isInRange(parsed.rawRepresentation)
        else {
            return false
        }
        return key.isValidSignature(parsed, for: message)
    }

    /// `true` when `r` and `s` are both in `[1, n - 1]`.
    private static func isInRange(_ raw: Data) -> Bool {
        guard raw.count == 64 else { return false }
        return [raw.prefix(32), raw.suffix(32)].allSatisfy { half in
            half.contains { $0 != 0 } && half.lexicographicallyPrecedes(groupOrder)
        }
    }
}
