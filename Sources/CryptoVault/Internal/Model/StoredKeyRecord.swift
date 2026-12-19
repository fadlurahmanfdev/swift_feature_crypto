//
//  StoredKeyRecord.swift
//  CryptoVault
//

import Foundation

/// What is stored per key: the wrapped seed and the public facts.
/// The seed is never stored in the clear.
///
///     | version (1) | protection (1) | publicKey (32) | wrappedSeed (rest) |
struct StoredKeyRecord: Sendable, Equatable {
    static let version: UInt8 = 0x01
    static let publicKeyByteCount = 32
    static let headerByteCount = 1 + 1 + publicKeyByteCount

    let protection: KeyProtection
    let publicKey: Data
    let wrappedSeed: Data

    init(protection: KeyProtection, publicKey: Data, wrappedSeed: Data) {
        self.protection = protection
        self.publicKey = publicKey
        self.wrappedSeed = wrappedSeed
    }

    /// Returns `nil` for anything that is not a well-formed record.
    init?(encoded: Data) {
        let data = Data(encoded)
        guard data.count > Self.headerByteCount,
              data[0] == Self.version,
              let protection = KeyProtection(rawValue: data[1])
        else {
            return nil
        }
        self.protection = protection
        self.publicKey = Data(data[2..<(2 + Self.publicKeyByteCount)])
        self.wrappedSeed = Data(data[Self.headerByteCount...])
    }

    var encoded: Data {
        var data = Data(capacity: Self.headerByteCount + wrappedSeed.count)
        data.append(Self.version)
        data.append(protection.rawValue)
        data.append(publicKey)
        data.append(wrappedSeed)
        return data
    }
}
