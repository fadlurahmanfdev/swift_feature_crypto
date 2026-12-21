import CryptoKit
import Foundation
import Security

@testable import CryptoVault

extension Data {
    /// Test helper: builds `Data` from a hex string.
    init(hex: String) {
        precondition(hex.count % 2 == 0, "odd hex length")
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        self.init(bytes)
    }
}

/// Loads a file from the package's `Vectors` folder, found by walking up from
/// this source file until `Package.swift` is found.
enum VectorLoader {
    static func load<T: Decodable>(_ name: String, as type: T.Type, file: StaticString = #filePath) throws -> T {
        var directory = URL(fileURLWithPath: "\(file)").deletingLastPathComponent()
        while !FileManager.default.fileExists(atPath: directory.appendingPathComponent("Package.swift").path) {
            let parent = directory.deletingLastPathComponent()
            precondition(parent != directory, "Package.swift not found")
            directory = parent
        }
        let url = directory.appendingPathComponent("Vectors/\(name).json")
        return try JSONDecoder().decode(T.self, from: Data(contentsOf: url))
    }
}

/// A `SeedVault` that keeps records in memory and wraps the seed with a real
/// ECIES wrapping key (a software EC key that lives in memory only). It tests
/// the signer's logic and the wrap and unwrap code without the Keychain.
final class InMemorySeedVault: SeedVault, @unchecked Sendable {
    private let lock = NSLock()
    private var storedRecord: StoredKeyRecord?
    private var wrappingKey: SecKey?
    private let hardwareAvailable: Bool

    init(hardwareAvailable: Bool = false) {
        self.hardwareAvailable = hardwareAvailable
    }

    func record() throws -> StoredKeyRecord? {
        lock.lock(); defer { lock.unlock() }
        return storedRecord
    }

    func create(seed: Data, publicKey: Data, requireHardware: Bool) throws -> StoredKeyRecord {
        lock.lock(); defer { lock.unlock() }
        guard storedRecord == nil else { throw CryptoVaultError.keyAlreadyExists }
        guard hardwareAvailable || !requireHardware else { throw CryptoVaultError.hardwareUnavailable }

        let key = try SecKeyWrapping.makeKey(tag: nil, hardware: false)
        let record = StoredKeyRecord(
            protection: hardwareAvailable ? .hardwareWrapped : .software,
            publicKey: publicKey,
            keyData: try SecKeyWrapping.wrap(seed, with: key)
        )
        wrappingKey = key
        storedRecord = record
        return record
    }

    func seed() throws -> Data {
        lock.lock(); defer { lock.unlock() }
        guard let record = storedRecord, let key = wrappingKey else {
            throw CryptoVaultError.keyUnavailable
        }
        return try SecKeyWrapping.unwrap(record.keyData, with: key)
    }

    func remove() throws {
        lock.lock(); defer { lock.unlock() }
        storedRecord = nil
        wrappingKey = nil
    }

    /// Simulates a lost or invalidated wrapping key (reinstall, restore).
    func loseWrappingKey() {
        lock.lock(); defer { lock.unlock() }
        wrappingKey = nil
    }
}

/// An `ECDSAKeyStore` that keeps the record in memory. With `hardware` set it
/// uses a real Secure Enclave key and restores it from its blob on every
/// signing call, like the Keychain store. Otherwise it keeps a software key.
/// Tests that need the enclave skip when `SecureEnclave.isAvailable` is false.
final class InMemoryECDSAKeyStore: ECDSAKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storedRecord: StoredKeyRecord?
    private var softwareKey: P256.Signing.PrivateKey?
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
            let key = try ECDSAKeys.makeEnclaveKey()
            storedRecord = StoredKeyRecord(
                protection: .hardware,
                publicKey: key.publicKey.x963Representation,
                keyData: key.dataRepresentation
            )
        } else {
            let key = P256.Signing.PrivateKey()
            softwareKey = key
            storedRecord = StoredKeyRecord(
                protection: .software,
                publicKey: key.publicKey.x963Representation,
                keyData: Data(repeating: 0, count: 1)
            )
        }
        return storedRecord!
    }

    func signingKey() throws -> any P256SigningKey {
        lock.lock(); defer { lock.unlock() }
        guard let record = storedRecord else { throw CryptoVaultError.keyUnavailable }
        if record.protection == .hardware {
            return try ECDSAKeys.restoreEnclaveKey(record.keyData)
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
        if let record = storedRecord, record.protection == .hardware {
            storedRecord = StoredKeyRecord(
                protection: .hardware, publicKey: record.publicKey, keyData: Data(repeating: 1, count: 16)
            )
        }
    }

    /// Stores a record whose public key belongs to another key.
    func installMismatchedRecord() {
        lock.lock(); defer { lock.unlock() }
        softwareKey = P256.Signing.PrivateKey()
        storedRecord = StoredKeyRecord(
            protection: .software,
            publicKey: P256.Signing.PrivateKey().publicKey.x963Representation,
            keyData: Data(repeating: 0, count: 1)
        )
    }
}
