//
//  DemoEnvelope.swift
//  example
//
//  The example app's envelope around AESGCMCipher. The AES demo and the
//  wrapped key demo both use it, so it lives in Shared. The layout is this
//  app's contract: the library only returns the sealed form
//  nonce | ciphertext | tag.
//

import CryptoKit
import CryptoVault
import Foundation

/// The example app's envelope around `AESGCMCipher`:
///
///     | version (1) | keyID (4) | nonce (12) | ciphertext (n) | tag (16) |
///
/// The authenticated data is `version | keyID | len(label) (2) | label | context`,
/// so a payload cannot be opened under another label, context or key ID.
struct DemoEnvelope {
    static let version: UInt8 = 0x01
    static let headerByteCount = 1 + 4

    let label: String

    func seal(_ plaintext: Data, using key: SymmetricKey, keyID: UInt32, context: Data) throws -> Data {
        let sealed = try AESGCMCipher.encrypt(
            plaintext, using: key, authenticating: aad(keyID: keyID, context: context)
        )
        var payload = Data([Self.version])
        withUnsafeBytes(of: keyID.bigEndian) { payload.append(contentsOf: $0) }
        payload.append(sealed)
        return payload
    }

    func open(_ payload: Data, using key: SymmetricKey, expectedKeyID: UInt32, context: Data) throws -> Data {
        let payload = Data(payload)
        guard payload.count >= Self.headerByteCount + AESGCMCipher.minimumSealedByteCount,
              payload[0] == Self.version,
              payload[1..<5].reduce(UInt32(0), { ($0 << 8) | UInt32($1) }) == expectedKeyID
        else {
            throw CryptoVaultError.decryptionFailed
        }
        return try AESGCMCipher.decrypt(
            payload.dropFirst(Self.headerByteCount),
            using: key,
            authenticating: aad(keyID: expectedKeyID, context: context)
        )
    }

    /// Logs what is in a payload: the plain header, the plain aad that is not
    /// in it, and the encrypted part.
    func describe(_ payload: Data, keyID: UInt32, context: Data, in log: DemoLog) {
        let nonceEnd = Self.headerByteCount + 12, tagStart = payload.count - 16
        log.add("payload (base64): \(payload.base64EncodedString())")
        log.add("  plain, in the payload: version \(payload[0]), key ID \(keyID), nonce \(payload.subdata(in: Self.headerByteCount..<nonceEnd).hex)")
        log.add("  plain, not in the payload (aad): label \(label), context \(context.text)")
        log.add("  encrypted: ciphertext \(payload.subdata(in: nonceEnd..<tagStart).hex), tag \(payload.subdata(in: tagStart..<payload.count).hex)")
    }

    private func aad(keyID: UInt32, context: Data) -> Data {
        let label = Data(self.label.utf8)
        var aad = Data([Self.version])
        withUnsafeBytes(of: keyID.bigEndian) { aad.append(contentsOf: $0) }
        withUnsafeBytes(of: UInt16(label.count).bigEndian) { aad.append(contentsOf: $0) }
        aad.append(label)
        aad.append(context)
        return aad
    }
}
