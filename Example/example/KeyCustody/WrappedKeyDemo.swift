//
//  WrappedKeyDemo.swift
//  example
//
//  Runs the app's AES key flow (WrappedKeyContract.swift) with CryptoVault and
//  logs each important step. The log prints fingerprints and sizes, never a
//  key.
//

import CryptoKit
import CryptoVault
import Foundation

enum WrappedKeyDemo {
    /// A new service per run, so a second tap never meets the first run's key.
    private static func makeFlow(log: DemoLog, runID: String) throws -> AESKeyVaultFlow {
        AESKeyVaultFlow(
            wrappingKey: try WrappingKey(configuration: WrappingKeyConfiguration(
                service: "\(WrappedKeyContract.wrappingService).\(runID)",
                requireHardware: WrappedKeyContract.requireHardware,
                userAuthentication: WrappedKeyContract.userAuthentication
            )),
            store: try KeychainDataStore(
                service: "\(WrappedKeyContract.storeService).\(runID)",
                accessibility: WrappedKeyContract.accessibility
            ),
            log: log
        )
    }

    /// Provision a key, read it back, use it, and swap roles for the wrapping.
    static func run() throws -> String {
        let log = DemoLog("WRAP")
        let runID = UUID().uuidString.prefix(8).lowercased()
        let flow = try makeFlow(log: log, runID: String(runID))
        let keyID = WrappedKeyContract.firstKeyID
        defer { flow.reset(keyIDs: [keyID]) }

        log.add("device: Secure Enclave \(SecureEnclave.isAvailable ? "available" : "not available (Simulator)")")
        log.add("policy: requireHardware \(WrappedKeyContract.requireHardware), user authentication \(WrappedKeyContract.userAuthentication), message limit \(WrappedKeyContract.messageLimitPerKey) per key")

        // 1. Provision: wrapping key, AES key, wrap, save.
        let original = try flow.provision(keyID: keyID)

        // 2. A later launch: only the wrapped bytes exist. Load and unwrap.
        let restored = try flow.load(keyID: keyID)
        log.add("unwrapped: fingerprint \(fingerprint(restored)) \(fingerprint(restored) == fingerprint(original) ? "matches" : "DIFFERS")")

        // 3. Use the key with the library's AES-GCM and this app's envelope.
        let envelope = DemoEnvelope(label: WrappedKeyContract.dataLabel)
        let context = Data("record-7".utf8)
        let payload = try envelope.seal(Data("P4ssw0rd".utf8), using: restored, keyID: keyID, context: context)
        let opened = try envelope.open(payload, using: original, expectedKeyID: keyID, context: context)
        log.add("sealed with the unwrapped key, opened with the first key: \(String(data: opened, encoding: .utf8) ?? "?")")

        // 4. Role swap: another party wraps to our public key, we unwrap.
        let info = try flow.wrappingKey.keyInfo()!
        let secret = Data("sent by another party".utf8)
        let wrappedByPeer = try KeyWrapper.wrap(secret, publicKey: info.publicKey)
        let unwrapped = try flow.wrappingKey.unwrap(wrappedByPeer)
        log.add("role swap: a party with only our public key wrapped \(secret.count) bytes, we unwrapped \(unwrapped.count) bytes, equal: \(unwrapped == secret)")

        log.add("cleanup: saved key and wrapping key deleted")
        return log.text
    }
}
