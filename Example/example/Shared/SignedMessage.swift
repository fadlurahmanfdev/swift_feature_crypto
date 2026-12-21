//
//  SignedMessage.swift
//  example
//
//  The bytes this app signs for its challenge flows. Ed25519, ECDSA and RSA
//  use the same layout with their own labels, so it lives in Shared. The
//  layout is the app's contract. The library signs whatever bytes it is given.
//

import Foundation

enum SignedMessage {
    /// The bytes that get signed:
    ///
    ///     | len(label) (4) | label | keyID (4) | len(identifier) (4) | identifier
    ///     | len(challenge) (4) | challenge | timestamp (8) |
    ///
    /// Integers are big-endian and every variable field is length-prefixed, so
    /// two different messages can never produce the same bytes. The label is
    /// the app's own and differs per flow. Both sides build it from their own
    /// state.
    static func build(
        label: String,
        keyID: UInt32,
        identifier: Data,
        challenge: Data,
        timestamp: Date
    ) -> Data {
        var data = Data()
        append(Data(label.utf8), to: &data)
        append(keyID, to: &data)
        append(identifier, to: &data)
        append(challenge, to: &data)
        append(UInt64(max(0, timestamp.timeIntervalSince1970)), to: &data)
        return data
    }

    private static func append(_ field: Data, to data: inout Data) {
        append(UInt32(field.count), to: &data)
        data.append(field)
    }

    private static func append<T: FixedWidthInteger>(_ value: T, to data: inout Data) {
        withUnsafeBytes(of: value.bigEndian) { data.append(contentsOf: $0) }
    }
}
