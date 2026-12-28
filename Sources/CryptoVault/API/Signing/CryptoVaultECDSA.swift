//
//  CryptoVaultECDSA.swift
//  CryptoVault
//

import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// ECDSA P-256 with SHA-256. A key is either inside the Secure Enclave and
/// named by a tag, or a pair of bytes in memory that your app keeps.
///
/// ## What the library does (the flow)
///
/// Creates both kinds of key. An enclave private key stays in the enclave. Signs
/// the bytes you pass, unchanged. Verifies only a strict DER signature with `r`
/// and `s` in range and a 65-byte public key, throws one error for every
/// failure, and accepts both a signature and its twin.
///
/// ## What your app decides (the contract)
///
/// Which kind of key, the tag, how an in-memory private key is protected, the
/// bytes to sign and where the verifying party gets the public key. Use a tag of its own, never one that `CryptoVaultECIES` uses, so one
/// key never does both jobs.
public struct CryptoVaultECDSA: Sendable {
    private static let algorithm = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256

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
        let key = P256.Signing.PrivateKey()
        return (key.rawRepresentation, key.publicKey.x963Representation)
    }

    /// Signs `message` with an in-memory `privateKey`.
    ///
    /// - Parameter privateKey: 32 bytes, from `generateKeyPair`.
    /// - Returns: The signature, strict DER.
    /// - Throws: `signingFailed` for every failure.
    public func sign(_ message: Data, privateKey: Data) throws -> Data {
        guard let key = try? P256.Signing.PrivateKey(rawRepresentation: privateKey),
              let signature = try? key.signature(for: message)
        else {
            throw CryptoVaultError.signingFailed
        }
        return signature.derRepresentation
    }

    /// Loads the key saved under `tag` and returns its public key. The private
    /// key never leaves the Secure Enclave.
    ///
    /// - Returns: The public key, or `nil` if no key has this tag.
    public func publicKey(tag: String) throws -> Data? {
        try CryptoVaultECIES().publicKey(tag: tag)
    }

    /// Signs `message` with the private key saved under `tag`.
    ///
    /// - Returns: The signature, strict DER.
    /// - Throws: `keyUnavailable` if no key has this tag,
    ///   `keyLocked`,
    ///   `userAuthenticationFailed`, `signingFailed`.
    public func sign(_ message: Data, tag: String) throws -> Data {
        try sign(message, tag: tag, context: nil)
    }

    /// The same as `sign(_:tag:)`, with your own `LAContext` for the user
    /// prompt. The library passes it to the Keychain unchanged.
    ///
    /// - Parameter context: Its texts, such as `localizedReason`, go to the
    ///   system prompt. `nil` behaves like the call without it. A context that
    ///   already passed can skip the next prompt, so use a new one when each
    ///   use needs its own approval.
    public func sign(_ message: Data, tag: String, context: LAContext?) throws -> Data {
        guard let key = try SecKeyWrapping.loadKey(tag: Data(tag.utf8), context: context) else {
            throw CryptoVaultError.keyUnavailable
        }
        var error: Unmanaged<CFError>?
        guard SecKeyIsAlgorithmSupported(key, .sign, Self.algorithm),
              let signature = SecKeyCreateSignature(key, Self.algorithm, message as CFData, &error) as Data?
        else {
            throw SecKeyWrapping.failure(error?.takeRetainedValue(), otherwise: .signingFailed)
        }
        return signature
    }

    /// Verifies a DER `signature` over `message` with a 65-byte public key. It
    /// needs no key of its own, so any party calls it.
    ///
    /// - Throws: `verificationFailed` for every failure.
    public static func verify(_ signature: Data, for message: Data, publicKey: Data) throws {
        guard ECDSAVerification.isValid(
            signature: Data(signature), message: Data(message), publicKey: Data(publicKey)
        ) else {
            throw CryptoVaultError.verificationFailed
        }
    }
}
