import CryptoKit
import Foundation

@testable import CryptoVault

/// A `P256AgreementKeyStore` that keeps the record in memory. With `hardware`
/// set it uses a real Secure Enclave key and restores it from its blob on
/// every agreement, like the Keychain store. Otherwise it keeps a software
/// key. Tests that need the enclave skip when `SecureEnclave.isAvailable` is
/// false.
final class InMemoryP256AgreementKeyStore: P256AgreementKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storedRecord: StoredKeyRecord?
    private var softwareKey: P256.KeyAgreement.PrivateKey?
    private let hardware: Bool

    init(hardware: Bool = false) {
        self.hardware = hardware
    }

    func record() throws -> StoredKeyRecord? {
        lock.lock(); defer { lock.unlock() }
        return storedRecord
    }

    func create(requireHardware: Bool) throws -> StoredKeyRecord {
        lock.lock(); defer { lock.unlock() }
        guard storedRecord == nil else { throw CryptoVaultError.keyAlreadyExists }
        guard hardware || !requireHardware else { throw CryptoVaultError.hardwareUnavailable }

        if hardware {
            let key = try P256AgreementKeys.makeEnclaveKey()
            storedRecord = StoredKeyRecord(
                protection: .hardware,
                publicKey: key.publicKey.x963Representation,
                keyData: key.dataRepresentation
            )
        } else {
            let key = P256.KeyAgreement.PrivateKey()
            softwareKey = key
            storedRecord = StoredKeyRecord(
                protection: .software,
                publicKey: key.publicKey.x963Representation,
                keyData: Data(repeating: 0, count: 1)
            )
        }
        return storedRecord!
    }

    func agreementKey() throws -> any P256AgreementPrivateKey {
        lock.lock(); defer { lock.unlock() }
        guard let record = storedRecord else { throw CryptoVaultError.keyUnavailable }
        if record.protection == .hardware {
            return try P256AgreementKeys.restoreEnclaveKey(record.keyData)
        }
        guard let key = softwareKey else { throw CryptoVaultError.keyUnavailable }
        return key
    }

    func remove() throws {
        lock.lock(); defer { lock.unlock() }
        storedRecord = nil
        softwareKey = nil
    }

    /// Simulates a lost or invalidated key (reinstall, restore).
    func loseKey() {
        lock.lock(); defer { lock.unlock() }
        softwareKey = nil
    }

    /// Stores a record whose public key belongs to another key.
    func installMismatchedRecord() {
        lock.lock(); defer { lock.unlock() }
        softwareKey = P256.KeyAgreement.PrivateKey()
        storedRecord = StoredKeyRecord(
            protection: .software,
            publicKey: P256.KeyAgreement.PrivateKey().publicKey.x963Representation,
            keyData: Data(repeating: 0, count: 1)
        )
    }
}
