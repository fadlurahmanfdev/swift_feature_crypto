//
//  AESDemo.swift
//  example
//
//  Two AES-GCM flows. `software` keeps the key in a variable. `secureEnclave`
//  keeps it in the Keychain, encrypted to a P-256 key inside the Secure
//  Enclave. The label, key ID, aad and names are this app's contract, see
//  AESContract.swift. The log prints every step. A real app never logs a key.
//

import CryptoKit
import CryptoVault
import Foundation

enum AESDemo {
    static func software() throws -> String {
        let log = DemoLog("AES")
        let key = AESCipherSteps.makeKey(log)
        try AESCipherSteps.sealAndOpen(key: key, log: log)
        return log.text
    }

    static func secureEnclave() throws -> String {
        let log = DemoLog("AES+SE")
        try log.requireSecureEnclave()

        // A new service per run, so a second tap never meets the first run's key.
        let service = "\(AESContract.enclaveService).\(UUID().uuidString.prefix(8).lowercased())"
        let store = try CryptoVaultSecureEnclaveKeyStore(configuration: CryptoVaultSecureEnclaveKeyStoreConfiguration(
            service: service,
            requireHardware: AESContract.requireHardware,
            userAuthentication: AESContract.userAuthentication,
            accessibility: AESContract.accessibility
        ))
        defer {
            try? store.delete(account: AESContract.keyAccount)
            try? store.deleteKey()
        }

        // 1. The AES key is made by the AES class, then saved as plain bytes.
        let key = AESCipherSteps.makeKey(log)
        try store.save(key.withUnsafeBytes { Data($0) }, account: AESContract.keyAccount)
        let info = try store.keyInfo()
        log.add("saved to the Keychain, encrypted to a P-256 key: \(info.map { "\($0.protection)" } ?? "?"), public key (base64): \(info?.publicKey.base64EncodedString() ?? "?")")

        // 2. Load it back: the enclave decrypts it.
        guard let bytes = try store.load(account: AESContract.keyAccount) else { throw CryptoVaultError.keyUnavailable }
        let restored = SymmetricKey(data: bytes)
        log.add("loaded from the Keychain, same key: \(fingerprint(restored) == fingerprint(key))")

        // 3. Use the loaded key.
        try AESCipherSteps.sealAndOpen(key: restored, log: log)

        // 4. A second save to the same account must fail.
        do {
            try store.save(bytes, account: AESContract.keyAccount)
            log.add("second save: unexpectedly worked")
        } catch {
            log.add("second save to the same account failed as expected: \(error)")
        }
        return log.text
    }
}

/// The steps both flows share.
private enum AESCipherSteps {
    static func makeKey(_ log: DemoLog) -> SymmetricKey {
        let key = CryptoVaultAES.generateKey()
        log.add("AES key (base64): \(key.withUnsafeBytes { Data($0) }.base64EncodedString()), fingerprint \(fingerprint(key))")
        return key
    }

    static func sealAndOpen(key: SymmetricKey, log: DemoLog) throws {
        let keyID = AESContract.demoKeyID
        let context = Data("demo-record-1".utf8)
        let plaintext = Data("P4ssw0rd".utf8)
        let aad = AESContract.aad(keyID: keyID, context: context)
        log.add("plain text: \(plaintext.text)")
        log.add("aad (not in the payload, \(aad.count) bytes): \(aad.hex)")

        let sealed = try CryptoVaultAES.encrypt(plaintext, using: key, authenticating: aad)
        log.add("sealed (\(sealed.count) bytes, base64): \(sealed.base64EncodedString())")
        log.addParts([
            ("nonce", sealed.prefix(12)),
            ("ciphertext", sealed.dropFirst(12).dropLast(16)),
            ("tag", sealed.suffix(16)),
        ].map { ($0.0, Data($0.1)) })

        log.add("decrypted: \(try CryptoVaultAES.decrypt(sealed, using: key, authenticating: aad).text)")

        var changed = sealed
        changed[changed.count - 1] ^= 0x01
        expectFailure("changed byte", log) { _ = try CryptoVaultAES.decrypt(changed, using: key, authenticating: aad) }
        expectFailure("wrong aad", log) {
            _ = try CryptoVaultAES.decrypt(sealed, using: key, authenticating: AESContract.aad(keyID: keyID + 1, context: context))
        }
        expectFailure("wrong key", log) { _ = try CryptoVaultAES.decrypt(sealed, using: CryptoVaultAES.generateKey(), authenticating: aad) }
    }

    private static func expectFailure(_ name: String, _ log: DemoLog, _ body: () throws -> Void) {
        do {
            try body()
            log.add("\(name): unexpectedly opened")
        } catch {
            log.add("\(name): rejected (\(error))")
        }
    }
}
