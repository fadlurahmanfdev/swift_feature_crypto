//
//  AESContract.swift
//  example
//
//  This file is the example app's own contract for AES-GCM. CryptoVault does
//  not know any of it: the library generates the key, picks the nonce and
//  seals the bytes it is given. This app decides the label, the key ID, the
//  authenticated data and the Keychain names.
//
//  AESDemo.swift runs the flow with the library.
//

import CryptoVault
import Foundation

/// The values this app picked for AES. Another app can pick others.
enum AESContract {
    /// The label of the AES demo flow. It goes into the authenticated data.
    static let demoLabel = "example/v1/aes-demo"

    /// The ID of the demo key. It goes into the authenticated data.
    static let demoKeyID: UInt32 = 1

    /// Names the Secure Enclave key and the Keychain items of the enclave demo.
    static let enclaveService = "com.example.aes-enclave"

    /// The Keychain account that holds the encrypted AES key.
    static let keyAccount = "aes.key.1"

    /// Whether this app refuses a device without a Secure Enclave. The enclave
    /// demo is about the chip, so it refuses.
    static let requireHardware = true

    /// `.none` keeps the demo free of prompts. A real app that guards a
    /// high-value key would use `.userPresence`.
    static let userAuthentication = CryptoVaultUserAuthentication.none

    /// The encrypted key is readable only while the device is unlocked.
    static let accessibility = CryptoVaultDataAccessibility.whenUnlockedThisDeviceOnly

    /// The authenticated data: `keyID (4) | len(label) (2) | label | context`.
    /// Sealing and opening must build it the same way, byte for byte.
    static func aad(keyID: UInt32, context: Data) -> Data {
        let label = Data(demoLabel.utf8)
        var aad = Data()
        withUnsafeBytes(of: keyID.bigEndian) { aad.append(contentsOf: $0) }
        withUnsafeBytes(of: UInt16(label.count).bigEndian) { aad.append(contentsOf: $0) }
        aad.append(label)
        aad.append(context)
        return aad
    }
}
