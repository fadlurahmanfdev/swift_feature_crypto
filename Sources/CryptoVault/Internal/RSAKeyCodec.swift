//
//  RSAKeyCodec.swift
//  CryptoVault
//

import Foundation

/// A public key that passed every check: strict DER, an odd modulus of 2048 to
/// 4096 bits and the exponent 65537. The only way to get one is
/// `RSAKeyCodec.publicKey(from:encoding:)`, so code that holds one needs no
/// second check.
struct RSAPublicKeyDER: Sendable, Equatable {
    /// PKCS#1 `RSAPublicKey`.
    let pkcs1: Data
    let modulusBitCount: Int

    /// The length of every wrapped key and every signature made with this key.
    var modulusByteCount: Int { (modulusBitCount + 7) / 8 }
}

/// Reads and writes RSA public keys. `SecKeyCopyAttributes` does not report the
/// exponent, so the library reads the DER itself, strictly: minimal lengths,
/// minimal positive integers, no trailing bytes.
enum RSAKeyCodec {
    static let minimumModulusBitCount = 2048
    static let maximumModulusBitCount = 4096
    static let publicExponent: [UInt8] = [0x01, 0x00, 0x01]

    /// DER of `SEQUENCE { OID rsaEncryption, NULL }`.
    private static let algorithmIdentifier: [UInt8] = [
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
    ]

    /// Returns `nil` for anything that is not a well-formed key in `encoding`
    /// with a size in range and the exponent 65537.
    static func publicKey(from data: Data, encoding: CryptoVaultRSAPublicKeyEncoding) -> RSAPublicKeyDER? {
        let bytes = [UInt8](data)
        let pkcs1: [UInt8]
        switch encoding {
        case .pkcs1:
            pkcs1 = bytes
        case .subjectPublicKeyInfo:
            guard let inner = unwrapSubjectPublicKeyInfo(bytes) else { return nil }
            pkcs1 = inner
        }
        guard let bitCount = validatedModulusBitCount(pkcs1) else { return nil }
        return RSAPublicKeyDER(pkcs1: Data(pkcs1), modulusBitCount: bitCount)
    }

    /// Writes a validated key in `encoding`.
    static func encode(_ key: RSAPublicKeyDER, as encoding: CryptoVaultRSAPublicKeyEncoding) -> Data {
        switch encoding {
        case .pkcs1:
            return key.pkcs1
        case .subjectPublicKeyInfo:
            let bitString = tlv(0x03, [0x00] + [UInt8](key.pkcs1))
            return Data(tlv(0x30, algorithmIdentifier + bitString))
        }
    }

    // MARK: - DER

    private static func unwrapSubjectPublicKeyInfo(_ bytes: [UInt8]) -> [UInt8]? {
        var outer = DERReader(bytes)
        guard let body = outer.read(tag: 0x30), outer.isAtEnd else { return nil }
        var reader = DERReader(body)
        guard let algorithm = reader.readRaw(tag: 0x30), algorithm == algorithmIdentifier,
              let bitString = reader.read(tag: 0x03), reader.isAtEnd,
              bitString.first == 0x00
        else {
            return nil
        }
        return Array(bitString.dropFirst())
    }

    private static func validatedModulusBitCount(_ pkcs1: [UInt8]) -> Int? {
        var outer = DERReader(pkcs1)
        guard let body = outer.read(tag: 0x30), outer.isAtEnd else { return nil }
        var reader = DERReader(body)
        guard let modulus = reader.readPositiveInteger(),
              let exponent = reader.readPositiveInteger(),
              reader.isAtEnd,
              exponent == publicExponent,
              let first = modulus.first,
              let last = modulus.last,
              last & 0x01 == 1
        else {
            return nil
        }
        let bitCount = (modulus.count - 1) * 8 + (8 - first.leadingZeroBitCount)
        guard (minimumModulusBitCount...maximumModulusBitCount).contains(bitCount) else { return nil }
        return bitCount
    }

    private static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        var out = [tag]
        switch content.count {
        case ..<0x80:
            out.append(UInt8(content.count))
        case ..<0x100:
            out += [0x81, UInt8(content.count)]
        default:
            out += [0x82, UInt8(content.count >> 8), UInt8(content.count & 0xFF)]
        }
        return out + content
    }

    /// A reader for the few DER forms an RSA public key uses. It rejects
    /// indefinite lengths, lengths that are not minimal, and anything longer
    /// than 65535 bytes.
    private struct DERReader {
        private let bytes: [UInt8]
        private var index = 0

        init(_ bytes: [UInt8]) {
            self.bytes = bytes
        }

        var isAtEnd: Bool { index == bytes.count }

        /// The content of the next element, which must have `tag`.
        mutating func read(tag: UInt8) -> [UInt8]? {
            guard let element = readElement(tag: tag) else { return nil }
            return element.content
        }

        /// The whole next element, header included.
        mutating func readRaw(tag: UInt8) -> [UInt8]? {
            guard let element = readElement(tag: tag) else { return nil }
            return element.raw
        }

        /// An INTEGER that is minimal and positive, with the sign byte removed.
        mutating func readPositiveInteger() -> [UInt8]? {
            guard let content = read(tag: 0x02), let first = content.first else { return nil }
            if first == 0x00 {
                guard content.count > 1, content[1] & 0x80 != 0 else { return nil }
                return Array(content.dropFirst())
            }
            return first & 0x80 == 0 ? content : nil
        }

        private mutating func readElement(tag: UInt8) -> (raw: [UInt8], content: [UInt8])? {
            let start = index
            guard index < bytes.count, bytes[index] == tag else { return nil }
            index += 1
            guard index < bytes.count else { return nil }

            let first = bytes[index]
            index += 1
            var length = Int(first)
            if first & 0x80 != 0 {
                let lengthByteCount = Int(first & 0x7F)
                guard (1...2).contains(lengthByteCount), index + lengthByteCount <= bytes.count else {
                    return nil
                }
                length = bytes[index..<index + lengthByteCount].reduce(0) { ($0 << 8) | Int($1) }
                index += lengthByteCount
                // Minimal: the long form is only for lengths a shorter form cannot hold.
                guard length >= (lengthByteCount == 1 ? 0x80 : 0x100) else { return nil }
            }
            guard index + length <= bytes.count else { return nil }
            let content = Array(bytes[index..<index + length])
            index += length
            return (Array(bytes[start..<index]), content)
        }
    }
}
