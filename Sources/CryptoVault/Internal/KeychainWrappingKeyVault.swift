//
//  KeychainWrappingKeyVault.swift
//  CryptoVault
//

import Foundation

/// Keeps the wrapping key in the Keychain, named by a tag built from the
/// service and a name. A Secure Enclave key is created inside the chip. Where
/// there is none, the key is a non-extractable software key. The tag is the
/// only thing that finds the key again, so the names are fixed: renaming one
/// would orphan every key already installed.
struct KeychainWrappingKeyVault: WrappingKeyVault {
    static let ed25519Name = "ed25519"
    static let ecdsaName = "ecdsa-p256"
    static let ecdhP256Name = "ecdh-p256"
    static let wrappingKeyName = "wrapping-key"

    let tag: Data

    init(service: String, name: String) {
        self.tag = Data("\(service).\(name).wrap".utf8)
    }

    func info() throws -> CryptoVaultECIESInfo? {
        guard let key = try SecKeyWrapping.loadKey(tag: tag) else { return nil }
        return try SecKeyWrapping.info(of: key)
    }

    func create(requireHardware: Bool, authentication: CryptoVaultUserAuthentication) throws -> CryptoVaultECIESInfo {
        try SecKeyWrapping.deleteKey(tag: tag)  // an orphan from an earlier failure

        // A software key cannot ask the user, so a user level needs the enclave.
        let needsHardware = requireHardware || authentication != .none
        let key: SecKey
        if SecKeyWrapping.isHardwareAvailable,
           let hardwareKey = try? SecKeyWrapping.makeKey(tag: tag, hardware: true, authentication: authentication) {
            key = hardwareKey
        } else {
            guard !needsHardware else { throw CryptoVaultError.hardwareUnavailable }
            key = try SecKeyWrapping.makeKey(tag: tag, hardware: false)
        }
        return try SecKeyWrapping.info(of: key)
    }

    func wrap(_ secret: Data) throws -> Data {
        guard let key = try SecKeyWrapping.loadKey(tag: tag) else {
            throw CryptoVaultError.keyUnavailable
        }
        return try SecKeyWrapping.wrap(secret, with: key)
    }

    func unwrap(_ wrapped: Data) throws -> Data {
        guard let key = try SecKeyWrapping.loadKey(tag: tag) else {
            throw CryptoVaultError.keyUnavailable
        }
        return try SecKeyWrapping.unwrap(wrapped, with: key)
    }

    func remove() throws {
        try SecKeyWrapping.deleteKey(tag: tag)
    }
}
