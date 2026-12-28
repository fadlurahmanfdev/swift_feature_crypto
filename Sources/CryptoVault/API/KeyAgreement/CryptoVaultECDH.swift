//
//  CryptoVaultECDH.swift
//  CryptoVault
//

import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// ECDH P-256. A key is either inside the Secure Enclave and named by a tag, or
/// a pair of bytes in memory that your app keeps.
///
/// ## What the library does (the flow)
///
/// Creates both kinds of key and agrees with the key named by a tag, inside the
/// Secure Enclave. Rejects a peer public key that is not a point on the curve.
///
/// ## What your app decides (the contract)
///
/// The tag and how each public key reaches the other party. Use a tag of its
/// own, never one that signs or encrypts. The shared secret is not a key:
/// derive a key from it with HKDF before you encrypt anything. ECDH does not
/// prove who the other party is.
public struct CryptoVaultECDH: Sendable {
    private static let algorithm = SecKeyAlgorithm.ecdhKeyExchangeStandard

    private let configuration: CryptoVaultSecureEnclaveConfiguration

    public init(configuration: CryptoVaultSecureEnclaveConfiguration = .init()) {
        self.configuration = configuration
    }

    /// Creates the key in the Secure Enclave and saves it in the Keychain.
    ///
    /// - Returns: The public key, 65 bytes, SEC 1 uncompressed.
    /// - Throws: `invalidConfiguration` for an empty tag, `keyAlreadyExists`,
    ///   `hardwareUnavailable`.
    public func generateSecureEnclaveKey(tag: String) throws -> Data {
        try SecureEnclaveKeyGenerator.generate(tag: tag, authentication: configuration.userAuthentication)
    }

    /// Creates a P-256 key pair in memory. It is not saved.
    ///
    /// Swift cannot zero `Data`, so keep the private key in the narrowest
    /// scope.
    ///
    /// - Returns: The private key (32 bytes) and the public key (65 bytes).
    public func generateKeyPair() -> (privateKey: Data, publicKey: Data) {
        let key = P256.KeyAgreement.PrivateKey()
        return (key.rawRepresentation, key.publicKey.x963Representation)
    }

    /// Derives a 32-byte key from a shared secret with HKDF-SHA256, for
    /// AES-256.
    ///
    /// - Parameters:
    ///   - sharedSecret: The result of `sharedSecret`.
    ///   - salt: Fixed, not secret, and the same on both sides.
    ///   - info: The bytes your app builds. They pass through unchanged.
    @available(iOS 14.0, *)
    public static func deriveKey(sharedSecret: Data, salt: Data, info: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: sharedSecret),
            salt: salt,
            info: info,
            outputByteCount: 32
        )
    }

    /// Agrees between an in-memory `privateKey` and `peerPublicKey`.
    ///
    /// - Parameter privateKey: 32 bytes, from `generateKeyPair`.
    /// - Parameter peerPublicKey: 65 bytes, SEC 1 uncompressed.
    /// - Returns: The shared secret, 32 bytes.
    /// - Throws: `keyAgreementFailed` for every failure.
    public func sharedSecret(privateKey: Data, peerPublicKey: Data) throws -> Data {
        guard peerPublicKey.count == 65, peerPublicKey.first == 0x04,
              let key = try? P256.KeyAgreement.PrivateKey(rawRepresentation: privateKey),
              let peerKey = try? P256.KeyAgreement.PublicKey(x963Representation: peerPublicKey),
              let secret = try? key.sharedSecretFromKeyAgreement(with: peerKey)
        else {
            throw CryptoVaultError.keyAgreementFailed
        }
        return secret.withUnsafeBytes { Data($0) }
    }

    /// Agrees between the private key saved under `tag` and `peerPublicKey`.
    /// The private key never leaves the Secure Enclave.
    ///
    /// - Parameter peerPublicKey: 65 bytes, SEC 1 uncompressed.
    /// - Returns: The shared secret, 32 bytes.
    /// - Throws: `keyUnavailable` if no key has this tag,
    ///   `keyLocked`,
    ///   `userAuthenticationFailed`, `keyAgreementFailed` for every other failure.
    public func sharedSecret(tag: String, peerPublicKey: Data) throws -> Data {
        try sharedSecret(tag: tag, peerPublicKey: peerPublicKey, context: nil)
    }

    /// The same as `sharedSecret(tag:peerPublicKey:)`, with your own `LAContext` for the user
    /// prompt. The library passes it to the Keychain unchanged.
    ///
    /// - Parameter context: Its texts, such as `localizedReason`, go to the
    ///   system prompt. `nil` behaves like the call without it. A context that
    ///   already passed can skip the next prompt, so use a new one when each
    ///   use needs its own approval.
    public func sharedSecret(tag: String, peerPublicKey: Data, context: LAContext?) throws -> Data {
        guard let key = try SecKeyWrapping.loadKey(tag: Data(tag.utf8), context: context) else {
            throw CryptoVaultError.keyUnavailable
        }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
        ]
        var error: Unmanaged<CFError>?
        guard peerPublicKey.count == 65, peerPublicKey.first == 0x04,
              let peerKey = SecKeyCreateWithData(Data(peerPublicKey) as CFData, attributes as CFDictionary, nil),
              SecKeyIsAlgorithmSupported(key, .keyExchange, Self.algorithm),
              let secret = SecKeyCopyKeyExchangeResult(
                  key, Self.algorithm, peerKey, [:] as CFDictionary, &error
              ) as Data?
        else {
            throw SecKeyWrapping.failure(error?.takeRetainedValue(), otherwise: .keyAgreementFailed)
        }
        return secret
    }
}
