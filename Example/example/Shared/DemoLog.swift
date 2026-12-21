//
//  DemoLog.swift
//  example
//
//  A tiny logger for the demos. Each line goes to the console and to the
//  result sheet. It is an example, so it prints public keys and sizes freely.
//  A real app never logs keys, plaintext or ciphertext.
//

import CryptoKit
import CryptoVault
import Foundation

final class DemoLog {
    private let tag: String
    private(set) var lines: [String] = []

    init(_ tag: String) {
        self.tag = tag
    }

    func add(_ text: String) {
        let line = "[\(tag)] \(text)"
        print(line)
        lines.append(line)
    }

    var text: String { lines.joined(separator: "\n") }

    /// The Secure Enclave demos stop on a device without one.
    func requireSecureEnclave() throws {
        add("Secure Enclave available: \(SecureEnclave.isAvailable)")
        guard SecureEnclave.isAvailable else { throw CryptoVaultError.hardwareUnavailable }
    }

    /// A signed message: its plain content, then the signature.
    func addSigned(
        _ who: String, label: String, keyID: UInt32, identifier: Data, challenge: Data, timestamp: Date, signature: Data
    ) {
        add("\(who) signed \"\(label)\": key ID \(keyID), identifier \(identifier.text), challenge \(challenge.hex), timestamp \(Int(timestamp.timeIntervalSince1970))")
        add("  signature (\(signature.count) bytes, base64): \(signature.base64EncodedString())")
    }

    /// One line per part of a payload.
    func addParts(_ parts: [(String, Data)]) {
        for (name, data) in parts {
            add("  \(name) (\(data.count) bytes): \(data.hex)")
        }
    }
}

extension Data {
    /// The bytes as text, for the plain values the demos use.
    var text: String { String(data: self, encoding: .utf8) ?? "?" }

    var hex: String { map { String(format: "%02x", $0) }.joined() }
}

/// The first 4 bytes of the SHA-256 of a key. Two parties that print the same
/// fingerprint hold the same key, and the key itself is never printed.
func fingerprint(_ key: SymmetricKey) -> String {
    key.withUnsafeBytes { Data(SHA256.hash(data: Data($0)).prefix(4)).hex }
}

/// The first 4 bytes of the SHA-256 of some bytes. Two parties that print the
/// same fingerprint built the same bytes, and the bytes are never printed.
func fingerprint(_ data: Data) -> String {
    Data(SHA256.hash(data: data).prefix(4)).hex
}
