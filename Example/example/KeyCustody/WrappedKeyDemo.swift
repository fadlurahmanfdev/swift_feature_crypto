//
//  WrappedKeyDemo.swift
//  example
//
//  The AES key flow with a Secure Enclave P-256 key (WrappedKeyContract.swift)
//  run with CryptoVault. The log prints the steps and their values. A real app
//  never logs a key.
//

import CryptoKit
import CryptoVault
import Foundation

enum WrappedKeyDemo {
    static func run() throws -> String {
        let log = DemoLog("AES+SE")

        // 1. The Secure Enclave must be there, or the demo stops.
        try log.requireSecureEnclave()

        // A new service per run, so a second tap never meets the first run's key.
        let runID = UUID().uuidString.prefix(8).lowercased()
        let flow = AESKeyVaultFlow(
            wrappingKey: try WrappingKey(configuration: WrappingKeyConfiguration(
                service: "\(WrappedKeyContract.wrappingService).\(runID)",
                requireHardware: WrappedKeyContract.requireHardware,
                userAuthentication: WrappedKeyContract.userAuthentication
            )),
            store: try KeychainDataStore(
                service: "\(WrappedKeyContract.storeService).\(runID)",
                accessibility: WrappedKeyContract.accessibility
            )
        )
        let keyID = WrappedKeyContract.firstKeyID
        defer { flow.reset(keyID: keyID) }

        // 2. The software AES key.
        let aesKey = AESGCMCipher.generateKey()
        log.add("AES key (base64): \(aesKey.withUnsafeBytes { Data($0) }.base64EncodedString())")

        // 3. The P-256 key, made inside the Secure Enclave.
        let info = try flow.wrappingKey.generateKey()
        log.add("P-256 key: \(info.protection), public key (base64): \(info.publicKey.base64EncodedString())")

        // 4. Encrypt the plain text with the AES key, and the AES key with the P-256 key.
        let envelope = DemoEnvelope(label: WrappedKeyContract.dataLabel)
        let plaintext = Data("P4ssw0rd".utf8)
        let context = Data("record-7".utf8)
        let payload = try envelope.seal(plaintext, using: aesKey, keyID: keyID, context: context)
        let wrapped = try flow.wrappingKey.wrap(aesKey)
        log.add("encrypted AES key (base64): \(wrapped.base64EncodedString())")
        log.add("plain text: \(plaintext.text)")
        envelope.describe(payload, keyID: keyID, context: context, in: log)

        // 5. Save both in the Keychain, then read them back.
        try flow.save(keyID: keyID, wrappedKey: wrapped, payload: payload)
        log.add("saved to the Keychain")
        let loaded = try flow.load(keyID: keyID)
        log.add("loaded payload (base64): \(loaded.payload.base64EncodedString())")

        // 6. Decrypt: the P-256 key unwraps the AES key, the AES key opens the payload.
        let restored = try flow.wrappingKey.unwrapSymmetricKey(loaded.wrappedKey)
        let opened = try envelope.open(loaded.payload, using: restored, expectedKeyID: keyID, context: context)
        log.add("decrypted: \(opened.text)")
        return log.text
    }
}
