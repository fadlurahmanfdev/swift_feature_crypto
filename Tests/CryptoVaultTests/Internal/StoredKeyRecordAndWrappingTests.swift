import XCTest

@testable import CryptoVault

final class StoredKeyRecordTests: XCTestCase {
    private let publicKey = Data(repeating: 0xAB, count: 32)
    private let wrapped = Data(repeating: 0xCD, count: 90)

    func testRoundTrip() throws {
        for protection in [KeyProtection.software, .hardwareWrapped] {
            let record = StoredKeyRecord(protection: protection, publicKey: publicKey, keyData: wrapped)
            let decoded = try XCTUnwrap(StoredKeyRecord(encoded: record.encoded))
            XCTAssertEqual(decoded, record)
        }
    }

    func testEcdsaRecordsUseA65ByteKeyAndAllThreeProtectionLevels() throws {
        let key = Data([0x04]) + Data(repeating: 0xAB, count: 64)
        for protection in [KeyProtection.software, .hardwareWrapped, .hardware] {
            let record = StoredKeyRecord(protection: protection, publicKey: key, keyData: wrapped)
            XCTAssertEqual(
                StoredKeyRecord(encoded: record.encoded, publicKeyByteCount: StoredKeyRecord.ecdsaPublicKeyByteCount),
                record
            )
        }
    }

    /// Records written before ECDSA existed must still read.
    func testTheEd25519LayoutIsUnchanged() throws {
        let record = StoredKeyRecord(protection: .hardwareWrapped, publicKey: publicKey, keyData: wrapped)
        XCTAssertEqual(record.encoded, Data([0x01, 0x01]) + publicKey + wrapped)
        XCTAssertEqual(KeyProtection.software.rawValue, 0)
        XCTAssertEqual(KeyProtection.hardwareWrapped.rawValue, 1)
        XCTAssertEqual(KeyProtection.hardware.rawValue, 2)
    }

    func testRoundTripFromDataSlice() throws {
        let record = StoredKeyRecord(protection: .software, publicKey: publicKey, keyData: wrapped)
        let padded = Data([0x01, 0x02]) + record.encoded
        XCTAssertEqual(StoredKeyRecord(encoded: padded[2...]), record)
    }

    func testMalformedRecordsAreRejected() {
        let good = StoredKeyRecord(protection: .software, publicKey: publicKey, keyData: wrapped).encoded

        XCTAssertNil(StoredKeyRecord(encoded: Data()))
        XCTAssertNil(StoredKeyRecord(encoded: good.prefix(34)), "no wrapped seed")
        XCTAssertNil(StoredKeyRecord(encoded: good.prefix(10)))

        var wrongVersion = good
        wrongVersion[0] = 0x02
        XCTAssertNil(StoredKeyRecord(encoded: wrongVersion))

        var wrongProtection = good
        wrongProtection[1] = 0x09
        XCTAssertNil(StoredKeyRecord(encoded: wrongProtection))
    }
}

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
            XCTAssertEqual(error as? CryptoVaultError, .keyUnavailable)
        }
    }

    func testChangedByteCannotBeUnwrapped() throws {
        let key = try SecKeyWrapping.makeKey(tag: nil, hardware: false)
        var wrapped = try SecKeyWrapping.wrap(Data(repeating: 1, count: 32), with: key)
        wrapped[wrapped.count - 1] ^= 0x01
        XCTAssertThrowsError(try SecKeyWrapping.unwrap(wrapped, with: key))
    }
}
