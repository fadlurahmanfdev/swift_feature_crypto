//
//  ECDSAVerification.swift
//  CryptoVault
//

import CryptoKit
import Foundation

/// The strict verification profile for ECDSA P-256 with SHA-256 (FIPS 186-5,
/// plus the extra checks the practice asks for), and the one place where
/// signature and public key encodings are converted. Used by `CryptoVaultECDSA`,
/// and for the own-signature check after signing. It never throws: every
/// failure is `false` or `nil`.
///
/// Rules, in this order:
/// 1. The signature decodes in the agreed encoding: exactly 64 bytes for raw,
///    strict DER (CryptoKit rejects BER forms, trailing bytes, negative and
///    padded integers) for DER.
/// 2. `r` and `s` are in `[1, n - 1]`. CryptoKit builds a signature object
///    from `r = 0` or `s = n`, so the range is checked here.
/// 3. Under `requireLowS`, `s` is at most `(n - 1) / 2`. CryptoKit accepts the
///    twin `(r, n - s)`, so the policy is enforced here.
/// 4. The public key decodes in the agreed encoding. CryptoKit rejects a
///    point off the curve, the point at infinity, an out-of-range coordinate,
///    another curve and trailing bytes.
/// 5. CryptoKit verifies the signature over the message, hashed once with
///    SHA-256.
enum ECDSAVerification {
    static let rawSignatureByteCount = 64

    /// The group order `n` of P-256, 32 bytes big-endian.
    private static let groupOrder: [UInt8] = hex(
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
    )

    /// `(n - 1) / 2`, 32 bytes big-endian.
    private static let halfOrder: [UInt8] = hex(
        "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8"
    )

    static func isValid(
        signature: Data,
        message: Data,
        publicKey: Data,
        format: CryptoVaultECDSAFormat
    ) -> Bool {
        guard let raw = rawSignature(from: Data(signature), encoding: format.signature),
              isInRange(raw),
              format.twin == .acceptBoth || isLowS(raw),
              let key = ECDSAKeyEncoding.publicKey(from: Data(publicKey), encoding: format.publicKey),
              let parsed = try? P256.Signing.ECDSASignature(rawRepresentation: raw)
        else {
            return false
        }
        return key.isValidSignature(parsed, for: Data(message))
    }

    // MARK: - Signature encoding

    /// The 64 raw bytes of a signature in the named encoding, or `nil`.
    static func rawSignature(from signature: Data, encoding: CryptoVaultECDSASignatureEncoding) -> Data? {
        switch encoding {
        case .raw:
            return signature.count == rawSignatureByteCount ? signature : nil
        case .der:
            guard let parsed = try? P256.Signing.ECDSASignature(derRepresentation: signature) else {
                return nil
            }
            return parsed.rawRepresentation
        }
    }

    /// The signature in the named encoding, from its 64 raw bytes.
    static func encode(raw: Data, as encoding: CryptoVaultECDSASignatureEncoding) -> Data? {
        guard raw.count == rawSignatureByteCount else { return nil }
        switch encoding {
        case .raw:
            return raw
        case .der:
            return (try? P256.Signing.ECDSASignature(rawRepresentation: raw))?.derRepresentation
        }
    }

    // MARK: - Range and twin

    /// `true` when `r` and `s` are both in `[1, n - 1]`.
    static func isInRange(_ raw: Data) -> Bool {
        guard raw.count == rawSignatureByteCount else { return false }
        let bytes = [UInt8](raw)
        return [Array(bytes[0..<32]), Array(bytes[32..<64])].allSatisfy { half in
            half.contains { $0 != 0 } && compare(half, groupOrder) < 0
        }
    }

    /// `true` when `s` is at most `(n - 1) / 2`.
    static func isLowS(_ raw: Data) -> Bool {
        guard raw.count == rawSignatureByteCount else { return false }
        return compare(Array([UInt8](raw)[32..<64]), halfOrder) <= 0
    }

    /// Returns the signature with `s` replaced by `n - s` when `s` is above
    /// `(n - 1) / 2`. Both forms verify.
    static func lowS(_ raw: Data) -> Data {
        guard raw.count == rawSignatureByteCount, !isLowS(raw) else { return raw }
        let s = Array([UInt8](raw)[32..<64])
        var result = [UInt8](repeating: 0, count: 32)
        var borrow = 0
        for index in stride(from: 31, through: 0, by: -1) {
            var value = Int(groupOrder[index]) - Int(s[index]) - borrow
            if value < 0 { value += 256; borrow = 1 } else { borrow = 0 }
            result[index] = UInt8(value)
        }
        return raw.prefix(32) + Data(result)
    }

    /// Compares two 32-byte big-endian integers: -1, 0 or 1.
    private static func compare(_ a: [UInt8], _ b: [UInt8]) -> Int {
        for index in 0..<32 where a[index] != b[index] {
            return a[index] < b[index] ? -1 : 1
        }
        return 0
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

/// Public key conversions. A key is stored as SEC 1 uncompressed and handed
/// out in the encoding the app named.
enum ECDSAKeyEncoding {
    static let x963ByteCount = 65

    /// Decodes and validates a public key. CryptoKit checks the curve and the
    /// point. The prefix check keeps compressed forms out of the x963 path.
    static func publicKey(from data: Data, encoding: CryptoVaultECDSAPublicKeyEncoding) -> P256.Signing.PublicKey? {
        switch encoding {
        case .x963:
            guard data.count == x963ByteCount, data.first == 0x04 else { return nil }
            return try? P256.Signing.PublicKey(x963Representation: data)
        case .subjectPublicKeyInfo:
            return try? P256.Signing.PublicKey(derRepresentation: data)
        }
    }

    /// The public key in the named encoding, from its SEC 1 uncompressed form.
    static func encode(x963 data: Data, as encoding: CryptoVaultECDSAPublicKeyEncoding) -> Data? {
        switch encoding {
        case .x963:
            return data
        case .subjectPublicKeyInfo:
            return (try? P256.Signing.PublicKey(x963Representation: data))?.derRepresentation
        }
    }
}
