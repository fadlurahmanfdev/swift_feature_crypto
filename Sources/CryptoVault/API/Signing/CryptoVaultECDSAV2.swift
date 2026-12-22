//
//  CryptoVaultECDSAV2.swift
//  CryptoVault
//

import Foundation
import Security

/// ECDSA P-256 with SHA-256, with keys inside the Secure Enclave. Each key is
/// named by a tag that your app chooses and keeps, because the tag is the only
/// way to find the key again.
///
/// ## What the library does (the flow)
///
/// Creates the key in the Secure Enclave, where the private key stays. Signs
/// the bytes you pass, unchanged. Verifies only a strict DER signature with `r`
/// and `s` in range and a 65-byte public key, throws one error for every
/// failure, and accepts both a signature and its twin.
///
/// ## What your app decides (the contract)
///
/// The tag, the bytes to sign and where the verifying party gets the public
/// key. Use a tag of its own, never one that `CryptoVaultECIES` uses, so one
/// key never does both jobs.
public struct CryptoVaultECDSAV2: Sendable {
    private static let algorithm = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256

    public init() {}

    /// Creates the key in the Secure Enclave and saves it in the Keychain.
    ///
    /// - Parameter tag: The name of the key. It must not be empty.
    /// - Returns: The public key, 65 bytes, SEC 1 uncompressed.
    /// - Throws: `invalidConfiguration` for an empty tag, `keyAlreadyExists`
    ///   if a key has this tag, `hardwareUnavailable` if there is no Secure
    ///   Enclave.
    public func generateKey(tag: String) throws -> Data {
        try CryptoVaultECIES().generateKey(tag: tag)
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
    /// - Throws: `keyUnavailable` if no key has this tag, `signingFailed`.
    public func sign(_ message: Data, tag: String) throws -> Data {
        guard let key = try SecKeyWrapping.loadKey(tag: Data(tag.utf8)) else {
            throw CryptoVaultError.keyUnavailable
        }
        guard SecKeyIsAlgorithmSupported(key, .sign, Self.algorithm),
              let signature = SecKeyCreateSignature(key, Self.algorithm, message as CFData, nil) as Data?
        else {
            throw CryptoVaultError.signingFailed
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
