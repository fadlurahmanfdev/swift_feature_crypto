//
//  StoredKeyRecord.swift
//  CryptoVault
//

import Foundation

/// What is stored per key: the protected key bytes and the public facts. The
/// private key is never stored in the clear.
///
///     | version (1) | protection (1) | publicKey (n) | keyData (rest) |
///
/// `keyData` is the wrapped Ed25519 seed, the wrapped P-256 scalar of a
/// software ECDSA key, or the opaque Secure Enclave blob of a hardware ECDSA
/// key. The length `n` of the public key depends on the scheme, so the reader
/// names it: 32 for Ed25519, 65 for ECDSA (SEC 1 uncompressed).
struct StoredKeyRecord: Sendable, Equatable {
    static let version: UInt8 = 0x01
    static let ed25519PublicKeyByteCount = 32
    static let ecdsaPublicKeyByteCount = 65

    let protection: CryptoVaultKeyProtection
    let publicKey: Data
    let keyData: Data

    init(protection: CryptoVaultKeyProtection, publicKey: Data, keyData: Data) {
        self.protection = protection
        self.publicKey = publicKey
        self.keyData = keyData
    }

    /// Returns `nil` for anything that is not a well-formed record.
    init?(encoded: Data, publicKeyByteCount: Int = StoredKeyRecord.ed25519PublicKeyByteCount) {
        let data = Data(encoded)
        let headerByteCount = 1 + 1 + publicKeyByteCount
        guard data.count > headerByteCount,
              data[0] == Self.version,
              let protection = CryptoVaultKeyProtection(rawValue: data[1])
        else {
            return nil
        }
        self.protection = protection
        self.publicKey = Data(data[2..<headerByteCount])
        self.keyData = Data(data[headerByteCount...])
    }

    var encoded: Data {
        var data = Data(capacity: 2 + publicKey.count + keyData.count)
        data.append(Self.version)
        data.append(protection.rawValue)
        data.append(publicKey)
        data.append(keyData)
        return data
    }
}
