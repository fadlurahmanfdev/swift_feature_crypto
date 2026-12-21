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
    private enum DemoError: Error {
        case shouldHaveFailed
    }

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

    /// Every way the flow refuses, and what the app does about it.
    static func rejected() throws -> String {
        let log = DemoLog("WRAP")
        let runID = String(UUID().uuidString.prefix(8).lowercased())
        let flow = try makeFlow(log: log, runID: runID)
        let keyID = WrappedKeyContract.firstKeyID
        let account = WrappedKeyContract.account(keyID: keyID)
        defer { flow.reset(keyIDs: [keyID, 2]) }

        _ = try flow.provision(keyID: keyID)

        // 1. Another key ID: nothing is saved there.
        try expectFailure(log, "load key ID 2") { _ = try flow.load(keyID: 2) }

        // 2. The save never overwrites. Rotation uses a new key ID.
        try expectFailure(log, "save key ID 1 again") {
            try flow.store.save(Data([1]), account: account)
        }
        log.add("app rule: rotate by saving key ID 2 first, then deleting key ID 1")

        // 3. A value copied to another key ID is refused by this app's layout.
        let value = try required(flow.store.load(account: account))
        try flow.store.save(value, account: WrappedKeyContract.account(keyID: 2))
        try expectFailure(log, "key ID 1 value found at key ID 2") { _ = try flow.load(keyID: 2) }

        // 4. A changed byte in the wrapped key. It looks the same as a lost key.
        var changed = value
        changed[changed.count - 1] ^= 0x01
        let stored = try required(StoredAESKey(encoded: changed, expectedKeyID: keyID))
        try expectFailure(log, "unwrap with one changed byte") {
            _ = try flow.wrappingKey.unwrapSymmetricKey(stored.wrapped)
        }

        // 5. A bad public key cannot be wrapped to.
        let good = P256.KeyAgreement.PrivateKey().publicKey.x963Representation
        var offCurve = good
        offCurve[offCurve.count - 1] ^= 0x01
        try expectFailure(log, "wrap to a point that is not on the curve") {
            _ = try KeyWrapper.wrap(Data(repeating: 1, count: 32), publicKey: offCurve)
        }

        // 6. The wrapping key is gone: a reinstall, a restore or a new device.
        try flow.wrappingKey.deleteKey()
        log.add("simulating key loss: the wrapping key is deleted")
        try expectFailure(log, "load key ID 1 without its wrapping key") { _ = try flow.load(keyID: keyID) }
        log.add("app rule: the AES key is unrecoverable. Create a wrapping key and a new AES key, then fetch the data again from its source. Never keep data whose only copy is under this key.")
        log.add("note: userAuthenticationFailed (a cancelled prompt) is different. The key is intact, so the app asks again and does not delete anything.")
        return log.text
    }


    private static func expectFailure(_ log: DemoLog, _ step: String, _ body: () throws -> Void) throws {
        do {
            try body()
            throw DemoError.shouldHaveFailed
        } catch let error as CryptoVaultError {
            log.add("\(step): rejected with \(error). The error does not say why.")
        }
    }

    private static func required<T>(_ value: T?) throws -> T {
        guard let value else { throw DemoError.shouldHaveFailed }
        return value
    }
}
