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

/// A `WrappingKeyVault` that keeps a real ECIES key (software, in memory only).
/// With `hardwareAvailable` it pretends to be the Secure Enclave: it reports
/// `.hardware` and honours the same `hardwareUnavailable` rules, so the
/// policy is tested without a chip.
final class InMemoryWrappingKeyVault: WrappingKeyVault, @unchecked Sendable {
    private let lock = NSLock()
    private var key: SecKey?
    private let hardwareAvailable: Bool

    init(hardwareAvailable: Bool = false) {
        self.hardwareAvailable = hardwareAvailable
    }

    func info() throws -> CryptoVaultP256Info? {
        lock.lock(); defer { lock.unlock() }
        return try key.map(report)
    }

    func create(requireHardware: Bool, authentication: UserAuthentication) throws -> CryptoVaultP256Info {
        lock.lock(); defer { lock.unlock() }
        guard hardwareAvailable || !(requireHardware || authentication != .none) else {
            throw CryptoVaultError.hardwareUnavailable
        }
        let created = try SecKeyWrapping.makeKey(tag: nil, hardware: false)
        key = created
        return try report(created)
    }

    func wrap(_ secret: Data) throws -> Data {
        lock.lock(); defer { lock.unlock() }
        guard let key else { throw CryptoVaultError.keyUnavailable }
        return try SecKeyWrapping.wrap(secret, with: key)
    }

    func unwrap(_ wrapped: Data) throws -> Data {
        lock.lock(); defer { lock.unlock() }
        guard let key else { throw CryptoVaultError.keyUnavailable }
        return try SecKeyWrapping.unwrap(wrapped, with: key)
    }

    func remove() throws {
        lock.lock(); defer { lock.unlock() }
        key = nil
    }

    private func report(_ key: SecKey) throws -> CryptoVaultP256Info {
        let info = try SecKeyWrapping.info(of: key)
        return CryptoVaultP256Info(publicKey: info.publicKey, protection: hardwareAvailable ? .hardware : .software)
    }
}

/// Shared storage for in-memory stores, so two stores with different services
/// can be checked for isolation.
final class InMemoryDataBacking: @unchecked Sendable {
    fileprivate let lock = NSLock()
    fileprivate var items: [String: Data] = [:]
}

/// A `SecureDataStore` that keeps bytes in memory, for the conformance suite
/// and for tests that need no Keychain.
struct InMemoryDataStore: SecureDataStore {
    let service: String
    let backing: InMemoryDataBacking

    func save(_ data: Data, account: String) throws {
        backing.lock.lock(); defer { backing.lock.unlock() }
        guard !account.isEmpty else { throw CryptoVaultError.invalidConfiguration }
        let name = "\(service)/\(account)"
        guard backing.items[name] == nil else { throw CryptoVaultError.keyAlreadyExists }
        backing.items[name] = data
    }

    func load(account: String) throws -> Data? {
        backing.lock.lock(); defer { backing.lock.unlock() }
        return backing.items["\(service)/\(account)"]
    }

    func delete(account: String) throws {
        backing.lock.lock(); defer { backing.lock.unlock() }
        backing.items["\(service)/\(account)"] = nil
    }
}

/// An `RSAKeyVault` that keeps the record in memory and wraps the private key
/// with a real ECIES key (a software EC key that lives in memory only). It
/// tests the RSA types without the Keychain. `create` takes the private key as
/// a parameter, so a test can also install a known key, such as a vector.
final class InMemoryRSAKeyVault: RSAKeyVault, @unchecked Sendable {
    private let lock = NSLock()
    private let wrapping: InMemoryWrappingKeyVault
    private var stored: StoredRSAKeyRecord?

    init(hardwareAvailable: Bool = false) {
        self.wrapping = InMemoryWrappingKeyVault(hardwareAvailable: hardwareAvailable)
    }

    func record() throws -> StoredRSAKeyRecord? {
        lock.lock(); defer { lock.unlock() }
        return stored
    }

    func create(
        privateKey: Data,
        publicKey: Data,
        requireHardware: Bool,
        authentication: UserAuthentication
    ) throws -> StoredRSAKeyRecord {
        lock.lock(); defer { lock.unlock() }
        guard stored == nil else { throw CryptoVaultError.keyAlreadyExists }

        let info = try wrapping.create(requireHardware: requireHardware, authentication: authentication)
        let record = StoredRSAKeyRecord(
            protection: info.wrappedSecretProtection,
            publicKey: publicKey,
            keyData: try wrapping.wrap(privateKey)
        )
        stored = record
        return record
    }

    func privateKey() throws -> Data {
        lock.lock(); defer { lock.unlock() }
        guard let stored else { throw CryptoVaultError.keyUnavailable }
        return try wrapping.unwrap(stored.keyData)
    }

    func remove() throws {
        lock.lock(); defer { lock.unlock() }
        stored = nil
        try wrapping.remove()
    }

    /// Simulates a lost or invalidated wrapping key (reinstall, restore).
    func loseWrappingKey() {
        try? wrapping.remove()
    }

    /// Stores a record whose public key belongs to another key.
    func replacePublicKey(with publicKey: Data) {
        lock.lock(); defer { lock.unlock() }
        guard let record = stored else { return }
        stored = StoredRSAKeyRecord(protection: record.protection, publicKey: publicKey, keyData: record.keyData)
    }
}

enum RSATestSupport {
    static func configuration(
        service: String = "test",
        modulus: RSAModulusPolicy = .require3072,
        encoding: RSAPublicKeyEncoding = .subjectPublicKeyInfo
    ) -> RSAKeyConfiguration {
        RSAKeyConfiguration(
            service: service,
            requireHardware: false,
            userAuthentication: .none,
            modulus: modulus,
            publicKeyEncoding: encoding
        )
    }

    static func unwrappingKey(
        vault: InMemoryRSAKeyVault = InMemoryRSAKeyVault(),
        encoding: RSAPublicKeyEncoding = .subjectPublicKeyInfo
    ) throws -> RSAUnwrappingKey {
        try RSAUnwrappingKey(configuration: configuration(encoding: encoding), vault: vault)
    }

    static func signer(
        vault: InMemoryRSAKeyVault = InMemoryRSAKeyVault(),
        encoding: RSAPublicKeyEncoding = .subjectPublicKeyInfo,
        maximumMessageByteCount: Int = 4_096
    ) throws -> RSASigner {
        try RSASigner(
            configuration: configuration(encoding: encoding),
            maximumMessageByteCount: maximumMessageByteCount,
            vault: vault
        )
    }

    /// A vault that holds a known private key, such as a vector.
    static func vault(privatePKCS1: Data, publicPKCS1: Data) throws -> InMemoryRSAKeyVault {
        let vault = InMemoryRSAKeyVault()
        _ = try vault.create(
            privateKey: privatePKCS1, publicKey: publicPKCS1, requireHardware: false, authentication: .none
        )
        return vault
    }

    /// A signature that the library must never accept: PKCS#1 v1.5, made with
    /// the Security framework.
    static func v15Signature(_ message: Data, privatePKCS1: Data) -> Data? {
        guard let key = RSASuite.privateKey(pkcs1: privatePKCS1) else { return nil }
        return SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, message as CFData, nil) as Data?
    }
}
