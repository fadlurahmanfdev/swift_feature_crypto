import XCTest

@testable import CryptoVault

final class SecKeyWrappingTests: XCTestCase {
    func testWrapAndUnwrapRoundTrip() throws {
        let key = try SecKeyWrapping.makeKey(tag: nil, hardware: false)
        let seed = Data((0..<32).map { UInt8($0) })

        let wrapped = try SecKeyWrapping.wrap(seed, with: key)
        XCTAssertNotEqual(wrapped, seed)
        XCTAssertGreaterThan(wrapped.count, seed.count)
        XCTAssertEqual(try SecKeyWrapping.unwrap(wrapped, with: key), seed)
    }

    func testWrappingIsRandomised() throws {
        let key = try SecKeyWrapping.makeKey(tag: nil, hardware: false)
        let seed = Data(repeating: 7, count: 32)
        XCTAssertNotEqual(try SecKeyWrapping.wrap(seed, with: key), try SecKeyWrapping.wrap(seed, with: key))
    }

    func testAnotherKeyCannotUnwrap() throws {
        let seed = Data(repeating: 9, count: 32)
        let wrapped = try SecKeyWrapping.wrap(seed, with: try SecKeyWrapping.makeKey(tag: nil, hardware: false))

        XCTAssertThrowsError(
            try SecKeyWrapping.unwrap(wrapped, with: try SecKeyWrapping.makeKey(tag: nil, hardware: false))
        ) { error in
            XCTAssertEqual(error as? CryptoVaultError, .decryptionFailed)
        }
    }

    func testChangedByteCannotBeUnwrapped() throws {
        let key = try SecKeyWrapping.makeKey(tag: nil, hardware: false)
        var wrapped = try SecKeyWrapping.wrap(Data(repeating: 1, count: 32), with: key)
        wrapped[wrapped.count - 1] ^= 0x01
        XCTAssertThrowsError(try SecKeyWrapping.unwrap(wrapped, with: key))
    }
}
