//
//  Ed25519Verification.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// The strict verification profile for Ed25519 (RFC 8032, plus the extra
/// checks the practice asks for). Used by `CryptoVaultEd25519`, and for the
/// own-signature check after signing. It never throws: every failure is `false`.
///
/// Rules, in this order:
/// 1. The signature is exactly 64 bytes and the public key exactly 32 bytes.
/// 2. The scalar half `S` of the signature is smaller than the group order `L`
///    (RFC 8032, Sections 5.1.7 and 8.4). Without it, a valid signature can be
///    rewritten into another valid one.
/// 3. The public key and the signature point `R` are canonically encoded and
///    are not small-order points.
/// 4. CryptoKit verifies the signature. It rejects a public key that does not
///    decode to a point on the curve.
enum Ed25519Verification {
    static let signatureByteCount = 64
    static let publicKeyByteCount = 32

    /// The group order `L = 2^252 + 27742317777372353535851937790883648493`,
    /// 32 bytes little-endian.
    private static let groupOrder: [UInt8] = hex(
        "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"
    )

    /// The field prime `p = 2^255 - 19`, 32 bytes little-endian.
    private static let fieldPrime: [UInt8] = hex(
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
    )

    /// The `y` coordinates of the points of order 1, 2, 4 and 8, little-endian:
    /// `1`, `p - 1`, `0`, and the two order-8 values. Each one is rejected
    /// with the sign bit clear and set. With the bit set, `1` and `p - 1`
    /// are non-canonical encodings of `x = 0`; the others are the points with
    /// the other `x`.
    private static let smallOrderY: [[UInt8]] = [
        hex("0100000000000000000000000000000000000000000000000000000000000000"),
        hex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hex("0000000000000000000000000000000000000000000000000000000000000000"),
        hex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
        hex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    ]

    private static let blockedPoints: Set<[UInt8]> = {
        var set = Set<[UInt8]>()
        for y in smallOrderY {
            set.insert(y)
            var withSignBit = y
            withSignBit[31] |= 0x80
            set.insert(withSignBit)
        }
        return set
    }()

    static func isValid(signature: Data, message: Data, publicKey: Data) -> Bool {
        guard signature.count == signatureByteCount,
              publicKey.count == publicKeyByteCount
        else {
            return false
        }

        let signature = [UInt8](signature)
        let publicKeyBytes = [UInt8](publicKey)

        guard isScalarBelowGroupOrder(Array(signature[32..<64])),
              isAcceptablePoint(publicKeyBytes),
              isAcceptablePoint(Array(signature[0..<32]))
        else {
            return false
        }

        guard let key = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKeyBytes) else {
            return false
        }
        return key.isValidSignature(signature, for: message)
    }

    /// `true` when the 32-byte little-endian scalar is smaller than `L`.
    static func isScalarBelowGroupOrder(_ scalar: [UInt8]) -> Bool {
        guard scalar.count == 32 else { return false }
        for index in stride(from: 31, through: 0, by: -1) {
            if scalar[index] != groupOrder[index] {
                return scalar[index] < groupOrder[index]
            }
        }
        return false  // equal to L
    }

    /// `true` when the 32-byte point encoding is canonical (`y < p`) and is
    /// not a small-order point.
    static func isAcceptablePoint(_ encoded: [UInt8]) -> Bool {
        guard encoded.count == 32 else { return false }

        var y = encoded
        y[31] &= 0x7f
        var below = false
        for index in stride(from: 31, through: 0, by: -1) {
            if y[index] != fieldPrime[index] {
                below = y[index] < fieldPrime[index]
                break
            }
        }
        guard below else { return false }  // y >= p: non-canonical

        return !blockedPoints.contains(encoded)
    }

    private static func hex(_ string: String) -> [UInt8] {
        var bytes: [UInt8] = []
        var index = string.startIndex
        while index < string.endIndex {
            let next = string.index(index, offsetBy: 2)
            bytes.append(UInt8(string[index..<next], radix: 16)!)
            index = next
        }
        return bytes
    }
}
