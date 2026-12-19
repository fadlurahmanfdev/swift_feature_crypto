//
//  SignedMessageEncoder.swift
//  CryptoVault
//

import Foundation

/// Encodes a signed message, format version 1. Every variable-length field is
/// prefixed with its length, so two different messages can never produce the
/// same bytes. Integers are big-endian.
///
///     | 0x01 | len(label) (4) | label | keyID (4)
///     | len(identifier) (4) | identifier | len(challenge) (4) | challenge
///     | timestamp (8) | len(content) (4) | content |
enum SignedMessageEncoder {
    static let formatVersion: UInt8 = 0x01

    static func encode(_ message: ResolvedSignedMessage) -> Data {
        var data = Data()
        data.append(formatVersion)
        appendField(message.label, to: &data)
        append(message.keyID, to: &data)
        appendField(message.identifier, to: &data)
        appendField(message.challenge, to: &data)
        append(message.timestamp, to: &data)
        appendField(message.content, to: &data)
        return data
    }

    /// The encoded size without building the data, so a huge message is
    /// refused before it is copied.
    static func encodedByteCount(_ message: ResolvedSignedMessage) -> Int {
        let fields = [message.label, message.identifier, message.challenge, message.content]
        let variable = fields.reduce(0) { $0 + 4 + $1.count }
        return 1 + variable + 4 + 8
    }

    private static func appendField(_ field: Data, to data: inout Data) {
        append(UInt32(clamping: field.count), to: &data)
        data.append(field)
    }

    private static func append<T: FixedWidthInteger>(_ value: T, to data: inout Data) {
        withUnsafeBytes(of: value.bigEndian) { data.append(contentsOf: $0) }
    }
}
