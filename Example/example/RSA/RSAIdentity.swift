//
//  RSAIdentity.swift
//  example
//
//  What one party of the RSA demo holds: a signing key and an unwrapping key
//  (the skill keeps them apart). The library has no in-memory RSA private
//  key, because its keys always live wrapped in the Keychain. So the server
//  holds plain Security keys in memory, and the software client does too. The
//  enclave client holds the library's `CryptoVaultRSA`.
//
//  Both kinds fit the same flow through this type. It is the example app's
//  own, CryptoVault does not know it.
//

import CryptoKit
import CryptoVault
import Foundation
import Security

/// The public facts of one RSA key, as the party that holds it claims them.
struct RSAKeyFacts {
    let publicKey: Data
    let modulusBitCount: Int
    let protection: CryptoVaultKeyProtection

    init(_ info: CryptoVaultRSAKeyInfo) {
        self.init(publicKey: info.publicKey, modulusBitCount: info.modulusBitCount, protection: info.protection)
    }

    init(publicKey: Data, modulusBitCount: Int, protection: CryptoVaultKeyProtection) {
        self.publicKey = publicKey
        self.modulusBitCount = modulusBitCount
        self.protection = protection
    }
}

/// The two keys of one party and what it can do with them.
struct RSAIdentity {
    let signing: RSAKeyFacts
    let unwrapping: RSAKeyFacts
    let sign: (Data) throws -> Data
    let unwrap: (Data) throws -> SymmetricKey
}

// MARK: - Software keys

/// An RSA key pair made with Security and kept in memory only. Signing is
/// RSA-PSS with SHA-256 and unwrapping is RSA-OAEP with SHA-256, the two
/// operations the library's verifier and wrapper expect. A real server in
/// another language does the same with its own library.
struct SoftwareRSAKey {
    enum KeyError: Error { case generationFailed }

    private let privateKey: SecKey
    let facts: RSAKeyFacts

    init(bits: Int) throws {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: bits,
        ]
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, nil),
              let publicKey = SecKeyCopyPublicKey(privateKey),
              let pkcs1 = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?
        else {
            throw KeyError.generationFailed
        }
        self.privateKey = privateKey
        self.facts = RSAKeyFacts(
            publicKey: Self.subjectPublicKeyInfo(fromPKCS1: pkcs1), modulusBitCount: bits, protection: .software
        )
    }

    func sign(_ message: Data) throws -> Data {
        guard let signature = SecKeyCreateSignature(
            privateKey, .rsaSignatureMessagePSSSHA256, message as CFData, nil
        ) as Data? else {
            throw CryptoVaultError.signingFailed
        }
        return signature
    }

    func unwrap(_ wrapped: Data) throws -> SymmetricKey {
        guard let secret = SecKeyCreateDecryptedData(
            privateKey, .rsaEncryptionOAEPSHA256, wrapped as CFData, nil
        ) as Data?, secret.count == 32 else {
            throw CryptoVaultError.decryptionFailed
        }
        return SymmetricKey(data: secret)
    }

    // MARK: DER

    /// Security exports `RSAPublicKey` (PKCS#1). The contract of this app is
    /// SubjectPublicKeyInfo, the form a Java or Go server reads, so wrap it:
    ///
    ///     SEQUENCE { SEQUENCE { OID rsaEncryption, NULL }, BIT STRING { 0x00, PKCS#1 } }
    static func subjectPublicKeyInfo(fromPKCS1 pkcs1: Data) -> Data {
        let algorithm = Data([0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00])
        return der(0x30, algorithm + der(0x03, Data([0x00]) + pkcs1))
    }

    private static func der(_ tag: UInt8, _ content: Data) -> Data {
        var data = Data([tag])
        if content.count < 128 {
            data.append(UInt8(content.count))
        } else {
            let length = withUnsafeBytes(of: UInt32(content.count).bigEndian) { Data($0) }.drop { $0 == 0 }
            data.append(0x80 | UInt8(length.count))
            data.append(contentsOf: length)
        }
        return data + content
    }
}
