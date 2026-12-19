//
//  Ed25519Signature.swift
//  CryptoVault
//

import Foundation

/// The result of signing a message.
public struct Ed25519Signature: Sendable, Equatable {
    /// The version byte at the start of `payload`.
    public static let payloadVersion: UInt8 = 0x01

    /// The key ID of the key that signed.
    public let keyID: UInt32

    /// The raw 64-byte Ed25519 signature.
    public let signature: Data

    /// The bytes to send to the recipient:
    ///
    ///     | version (1) | keyID (4, big-endian) | signature (64) |
    ///
    /// 69 bytes. The recipient checks the length and the version before it
    /// loads the key by `keyID`.
    public let payload: Data

    init(keyID: UInt32, signature: Data) {
        self.keyID = keyID
        self.signature = signature

        var payload = Data(capacity: 1 + 4 + signature.count)
        payload.append(Self.payloadVersion)
        withUnsafeBytes(of: keyID.bigEndian) { payload.append(contentsOf: $0) }
        payload.append(signature)
        self.payload = payload
    }
}
