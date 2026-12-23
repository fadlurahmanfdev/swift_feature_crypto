//
//  Algorithm.swift
//  example
//
//  The menu of the example app: an algorithm has demos, and a demo is either
//  a software flow (every key is a variable) or a Secure Enclave flow (the
//  mobile client's key is protected by an enclave P-256 key). The server side
//  of every demo is always a variable.
//

import Foundation

enum DemoMode: String, CaseIterable {
    case software = "Software"
    case secureEnclave = "Secure Enclave"
}

struct Demo: Identifiable {
    var id: String { "\(mode.rawValue)/\(title)" }

    let title: String
    let description: String
    let mode: DemoMode
    /// Returns the log text for the result sheet.
    let run: @Sendable () throws -> String
}

struct Algorithm: Identifiable {
    var id: String { title }

    let title: String
    let description: String
    let icon: String
    let demos: [Demo]
}

extension Algorithm {
    static let all: [Algorithm] = [
        Algorithm(
            title: "AES-GCM",
            description: "Encrypt and decrypt data on this device",
            icon: "lock.rotation",
            demos: [
                Demo(
                    title: "P-256 key and AES key",
                    description: "Create a P-256 key in the Secure Enclave (throws if it exists), then an AES key in software",
                    mode: .secureEnclave,
                    run: { try AESDemo.run() }
                ),
            ]
        ),
        Algorithm(
            title: "ECIES P-256",
            description: "Encrypt a secret to a P-256 key",
            icon: "lock",
            demos: [
                Demo(
                    title: "Software key",
                    description: "Create a P-256 key pair in memory, encrypt to its public key, decrypt",
                    mode: .software,
                    run: { try ECIESDemo.runSoftware() }
                ),
                Demo(
                    title: "Secure Enclave key",
                    description: "Create or load a P-256 key in the Secure Enclave, encrypt to it, decrypt",
                    mode: .secureEnclave,
                    run: { try ECIESDemo.runSecureEnclave() }
                ),
            ]
        ),
        Algorithm(
            title: "RSA",
            description: "Create a P-256 key and an RSA key",
            icon: "lock.doc",
            demos: [
                Demo(
                    title: "P-256 key and RSA key",
                    description: "Create a P-256 key in the Secure Enclave (throws if it exists), then an RSA key in software",
                    mode: .secureEnclave,
                    run: { try RSADemo.run() }
                ),
            ]
        ),
        Algorithm(
            title: "Ed25519",
            description: "Create a P-256 key and an Ed25519 key",
            icon: "checkmark.shield",
            demos: [
                Demo(
                    title: "P-256 key and Ed25519 key",
                    description: "Create a P-256 key in the Secure Enclave (throws if it exists), then an Ed25519 key in software",
                    mode: .secureEnclave,
                    run: { try Ed25519Demo.run() }
                ),
            ]
        ),
        Algorithm(
            title: "ECDSA P-256",
            description: "Sign with a P-256 key and verify",
            icon: "signature",
            demos: [
                Demo(
                    title: "Software key",
                    description: "Create a P-256 key pair in memory, sign a payload, verify it",
                    mode: .software,
                    run: { try ECDSADemo.runSoftware() }
                ),
                Demo(
                    title: "Secure Enclave key",
                    description: "Create or load a P-256 key in the Secure Enclave, sign a payload, verify it",
                    mode: .secureEnclave,
                    run: { try ECDSADemo.runSecureEnclave() }
                ),
            ]
        ),
        Algorithm(
            title: "ECDH P-256",
            description: "Make a shared secret",
            icon: "arrow.left.arrow.right",
            demos: [
                Demo(
                    title: "Client secret",
                    description: "Create the client P-256 key in the Secure Enclave (throws if it exists) and a server key pair in memory, then make the client secret",
                    mode: .secureEnclave,
                    run: { try ECDHDemo.run() }
                ),
            ]
        ),
        Algorithm(
            title: "X25519",
            description: "Make key pairs for a key agreement",
            icon: "key.horizontal",
            demos: [
                Demo(
                    title: "Key pairs",
                    description: "Create an ephemeral and a recipient key pair in memory, then make the shared secret and the AES key on both sides and encrypt and decrypt a password",
                    mode: .software,
                    run: { try X25519Demo.run() }
                ),
            ]
        ),
        Algorithm(
            title: "HPKE",
            description: "Seal to a public key, open with the private key",
            icon: "envelope.badge.shield.half.filled",
            demos: [
                Demo(
                    title: "Seal and open",
                    description: "Create a recipient key pair in memory, seal to its public key, open with its private key",
                    mode: .software,
                    run: {
                        // CryptoKit HPKE needs iOS 17, and the app still targets iOS 16.
                        guard #available(iOS 17.0, macOS 14.0, *) else { return "HPKE needs iOS 17 or later." }
                        return try HPKEDemo.run()
                    }
                ),
            ]
        ),
    ]
}
