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
