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

    func info() throws -> CryptoVaultECIESInfo? {
        lock.lock(); defer { lock.unlock() }
        return try key.map(report)
    }

    func create(requireHardware: Bool, authentication: UserAuthentication) throws -> CryptoVaultECIESInfo {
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

    private func report(_ key: SecKey) throws -> CryptoVaultECIESInfo {
        let info = try SecKeyWrapping.info(of: key)
        return CryptoVaultECIESInfo(publicKey: info.publicKey, protection: hardwareAvailable ? .hardware : .software)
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
