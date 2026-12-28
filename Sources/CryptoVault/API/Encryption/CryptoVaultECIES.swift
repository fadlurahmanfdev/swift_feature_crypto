//
//  CryptoVaultECIES.swift
//  CryptoVault
//

import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// ECIES on P-256 with X9.63 SHA-256 and AES-GCM. A key is either inside the
/// Secure Enclave and named by a tag, or a pair of bytes in memory that your app
/// keeps.
///
/// ## What the library does (the flow)
///
/// Creates both kinds of key, encrypts to a public key and decrypts with either
/// kind of private key. An enclave private key stays in the enclave.
///
/// ## What your app decides (the contract)
///
/// Which kind of key, the tag, how an in-memory private key is protected, the
/// secret and where the encrypted bytes are kept.
public struct CryptoVaultECIES: Sendable {
    private let configuration: CryptoVaultSecureEnclaveConfiguration

    public init(configuration: CryptoVaultSecureEnclaveConfiguration = .init()) {
        self.configuration = configuration
    }

    /// Creates the key in the Secure Enclave and saves it in the Keychain.
    ///
    /// - Parameter tag: The name of the key. It must not be empty.
    /// - Returns: The public key, 65 bytes, SEC 1 uncompressed.
    /// - Throws: `invalidConfiguration` for an empty tag, `keyAlreadyExists`
    ///   if a key has this tag, `hardwareUnavailable` if there is no Secure
    ///   Enclave.
    public func generateSecureEnclaveKey(tag: String) throws -> Data {
        try SecureEnclaveKeyGenerator.generate(tag: tag, authentication: configuration.userAuthentication)
    }

    /// Creates a P-256 key pair in software, in memory. It is not saved.
    ///
    /// Swift cannot zero `Data`, so keep the private key in the narrowest
    /// scope.
    ///
    /// - Returns: The private key (32 bytes) and the public key (65 bytes).
    public func generateKeyPair() -> (privateKey: Data, publicKey: Data) {
        let key = P256.KeyAgreement.PrivateKey()
        return (key.rawRepresentation, key.publicKey.x963Representation)
    }

    /// Encrypts `secret` to a 65-byte public key. It needs no key of its own, so
    /// any party calls it.
    ///
    /// - Returns: `ephemeral public key (65) | ciphertext (n) | tag (16)`.
    /// - Throws: `wrappingFailed` for every failure.
    public static func encrypt(_ secret: Data, publicKey: Data) throws -> Data {
        guard publicKey.count == 65, publicKey.first == 0x04,
              (try? P256.KeyAgreement.PublicKey(x963Representation: publicKey)) != nil,
              let key = try? SecKeyWrapping.makePublicKey(x963: Data(publicKey)),
              let encrypted = try? SecKeyWrapping.wrap(secret, to: key)
        else {
            throw CryptoVaultError.wrappingFailed
        }
        return encrypted
    }

    /// Decrypts `encrypted` with an in-memory `privateKey`.
    ///
    /// - Parameter privateKey: 32 bytes, from `generateKeyPair`.
    /// - Throws: `decryptionFailed` for every failure.
    public func decrypt(_ encrypted: Data, privateKey: Data) throws -> Data {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        ]
        guard let parsed = try? P256.KeyAgreement.PrivateKey(rawRepresentation: privateKey),
              let key = SecKeyCreateWithData(
                  parsed.x963Representation as CFData, attributes as CFDictionary, nil
              ),
              let secret = try? SecKeyWrapping.unwrap(Data(encrypted), with: key)
        else {
            throw CryptoVaultError.decryptionFailed
        }
        return secret
    }

    /// Encrypts `secret` with the public key of the key saved under `tag`. It
    /// needs no Secure Enclave access and no user.
    ///
    /// - Returns: `ephemeral public key (65) | ciphertext (n) | tag (16)`.
    /// - Throws: `keyUnavailable` if no key has this tag, `keyLocked`,
    ///   `storageFailed`.
    public func encrypt(_ secret: Data, tag: String) throws -> Data {
        guard let key = try SecKeyWrapping.loadKey(tag: Data(tag.utf8)) else {
            throw CryptoVaultError.keyUnavailable
        }
        return try SecKeyWrapping.wrap(secret, with: key)
    }

    /// Reads the public key of the key saved under `tag`. It needs no Secure
    /// Enclave access and no user.
    ///
    /// - Returns: The public key, or `nil` if no key has this tag.
    public func publicKey(tag: String) throws -> Data? {
        try SecKeyWrapping.loadKey(tag: Data(tag.utf8)).map { try SecKeyWrapping.publicKey(of: $0) }
    }

    /// Decrypts `encrypted` with the private key saved under `tag`. This runs
    /// inside the Secure Enclave. The private key never leaves it.
    ///
    /// - Throws: `keyUnavailable` if no key has this tag, `keyLocked`,
    ///   `userAuthenticationFailed`, `decryptionFailed` if the bytes do not open.
    public func decrypt(_ encrypted: Data, tag: String) throws -> Data {
        try decrypt(encrypted, tag: tag, context: nil)
    }

    /// The same as `decrypt(_:tag:)`, with your own `LAContext` for the user
    /// prompt. The library passes it to the Keychain unchanged.
    ///
    /// - Parameter context: Its texts, such as `localizedReason`, go to the
    ///   system prompt. `nil` behaves like the call without it. A context that
    ///   already passed can skip the next prompt, so use a new one when each
    ///   use needs its own approval.
    public func decrypt(_ encrypted: Data, tag: String, context: LAContext?) throws -> Data {
        guard let key = try SecKeyWrapping.loadKey(tag: Data(tag.utf8), context: context) else {
            throw CryptoVaultError.keyUnavailable
        }
        return try SecKeyWrapping.unwrap(encrypted, with: key)
    }
}
