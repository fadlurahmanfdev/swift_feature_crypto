//
//  StoredRSAKeyRecord.swift
//  CryptoVault
//

import Foundation

/// What is stored for one RSA key: the wrapped private key and the public
/// facts. The private key is never stored in the clear.
///
///     | version (1) | protection (1) | publicKey length (2) | publicKey (n) | keyData (rest) |
///
/// `publicKey` is a PKCS#1 `RSAPublicKey` and `keyData` is the PKCS#1 private
/// key wrapped by a P-256 key. The public key length depends on the modulus,
/// so it is part of the record. `StoredKeyRecord` fixes that length per scheme
/// and its layout must not change for keys that are already installed, so RSA
/// has its own record.
struct StoredRSAKeyRecord: Sendable, Equatable {
    static let version: UInt8 = 0x01
    private static let headerByteCount = 1 + 1 + 2

    let protection: CryptoVaultKeyProtection
    let publicKey: Data
    let keyData: Data

    init(protection: CryptoVaultKeyProtection, publicKey: Data, keyData: Data) {
        self.protection = protection
        self.publicKey = publicKey
        self.keyData = keyData
    }

    /// Returns `nil` for anything that is not a well-formed record, including a
    /// public key that fails `RSAKeyCodec`.
    init?(encoded: Data) {
        let data = Data(encoded)
        guard data.count > Self.headerByteCount,
              data[0] == Self.version,
              let protection = CryptoVaultKeyProtection(rawValue: data[1])
        else {
            return nil
        }
        let publicKeyByteCount = Int(data[2]) << 8 | Int(data[3])
        let keyDataStart = Self.headerByteCount + publicKeyByteCount
        guard publicKeyByteCount > 0, data.count > keyDataStart else { return nil }

        let publicKey = Data(data[Self.headerByteCount..<keyDataStart])
        guard RSAKeyCodec.publicKey(from: publicKey, encoding: .pkcs1) != nil else { return nil }

        self.protection = protection
        self.publicKey = publicKey
        self.keyData = Data(data[keyDataStart...])
    }

    var encoded: Data {
        var data = Data(capacity: Self.headerByteCount + publicKey.count + keyData.count)
        data.append(Self.version)
        data.append(protection.rawValue)
        data.append(UInt8(publicKey.count >> 8))
        data.append(UInt8(publicKey.count & 0xFF))
        data.append(publicKey)
        data.append(keyData)
        return data
    }
}
