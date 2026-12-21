import XCTest

@testable import CryptoVault

/// The rules every `SecureDataStore` follows. The in-memory store runs it on
/// every platform, the Keychain store runs the same checks on iOS (see
/// `KeychainDataStoreTests`).
enum SecureDataStoreConformance {
    static func check(
        makeStore: (String) throws -> any SecureDataStore,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let service = "com.cryptovault.tests.\(UUID().uuidString)"
        let store = try makeStore(service)
        let other = try makeStore(service + ".other")
        let bytes = Data([1, 2, 3])
        defer {
            try? store.delete(account: "a")
            try? other.delete(account: "a")
        }

        XCTAssertNil(try store.load(account: "a"), "a missing account is nil", file: file, line: line)
        XCTAssertNoThrow(try store.delete(account: "a"), "deleting a missing account is fine", file: file, line: line)

        try store.save(bytes, account: "a")
        XCTAssertEqual(try store.load(account: "a"), bytes, file: file, line: line)

        XCTAssertThrowsError(try store.save(Data([9]), account: "a"), file: file, line: line) { error in
            XCTAssertEqual(error as? CryptoVaultError, .keyAlreadyExists, file: file, line: line)
        }
        XCTAssertEqual(try store.load(account: "a"), bytes, "a refused save changes nothing", file: file, line: line)

        XCTAssertNil(try other.load(account: "a"), "services are isolated", file: file, line: line)

        try store.delete(account: "a")
        XCTAssertNil(try store.load(account: "a"), file: file, line: line)
        try store.save(bytes, account: "a")  // a deleted account can be used again
    }
}

final class InMemoryDataStoreConformanceTests: XCTestCase {
    func testInMemoryStoreFollowsTheRules() throws {
        let backing = InMemoryDataBacking()
        try SecureDataStoreConformance.check { InMemoryDataStore(service: $0, backing: backing) }
    }
}
