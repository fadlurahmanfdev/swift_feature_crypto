import XCTest

@testable import CryptoVault

final class RSASuiteTests: XCTestCase {
    /// Records the sizes asked for and answers only for the sizes in `available`.
    private final class FakeGenerator {
        private(set) var asked: [Int] = []
        private let available: Set<Int>
        private let returned: [Int: Int]

        /// `returned` maps a size that was asked for to the size of the key that
        /// is handed back, to simulate a key store that gives another size.
        init(available: Set<Int>, returned: [Int: Int] = [:]) {
            self.available = available
            self.returned = returned
        }

        func make(_ bitCount: Int) -> SecKey? {
            asked.append(bitCount)
            guard available.contains(bitCount) else { return nil }
            return RSASuite.securityGenerator(returned[bitCount] ?? bitCount)
        }
    }

    func testItAsksFor3072BitsOnly() throws {
        let generator = FakeGenerator(available: [3072, 2048])
        let pair = try RSASuite.generateKeyPair(using: generator.make)
        XCTAssertEqual(pair.publicKey.modulusBitCount, 3072)
        XCTAssertEqual(generator.asked, [3072])
    }

    func testThereIsNoSmallerFallback() {
        let generator = FakeGenerator(available: [2048])
        XCTAssertThrowsError(try RSASuite.generateKeyPair(using: generator.make)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .storageFailed)
        }
        XCTAssertEqual(generator.asked, [3072])
    }

    /// A key whose real size is not the size asked for is not used.
    func testAKeyOfAnotherSizeIsNotUsed() {
        let generator = FakeGenerator(available: [3072], returned: [3072: 2048])
        XCTAssertThrowsError(try RSASuite.generateKeyPair(using: generator.make)) { error in
            XCTAssertEqual(error as? CryptoVaultError, .storageFailed)
        }
    }

    func testTheSuiteIsSupportedByTheSecurityFramework() throws {
        let pair = try RSASuite.generateKeyPair()
        let privateKey = try XCTUnwrap(RSASuite.privateKey(pkcs1: pair.privateKey))
        let publicKey = try XCTUnwrap(RSASuite.publicKey(pair.publicKey))

        XCTAssertTrue(SecKeyIsAlgorithmSupported(publicKey, .encrypt, RSASuite.encryption))
        XCTAssertTrue(SecKeyIsAlgorithmSupported(privateKey, .decrypt, RSASuite.encryption))
        XCTAssertTrue(SecKeyIsAlgorithmSupported(privateKey, .sign, RSASuite.signature))
        XCTAssertTrue(SecKeyIsAlgorithmSupported(publicKey, .verify, RSASuite.signature))
        XCTAssertEqual(RSASuite.publicKey(of: privateKey), pair.publicKey)
    }
}
