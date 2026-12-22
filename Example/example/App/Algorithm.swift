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
            description: "Sign a login on the client, verify it on the server",
            icon: "signature",
            demos: [
                Demo(
                    title: "Client key in memory",
                    description: "Enroll a key, sign a login, verify it, then swap roles",
                    mode: .software,
                    run: { try ECDSADemo.software() }
                ),
                Demo(
                    title: "Client key in the enclave",
                    description: "The same flow, with the P-256 key made inside the Secure Enclave",
                    mode: .secureEnclave,
                    run: { try ECDSADemo.secureEnclave() }
                ),
            ]
        ),
        Algorithm(
            title: "ECDH and HKDF",
            description: "Agree on a key, then encrypt both ways",
            icon: "arrow.left.arrow.right",
            demos: [
                Demo(
                    title: "X25519 keys in memory",
                    description: "A one-time server key and a client key agree, then both directions encrypt",
                    mode: .software,
                    run: { try ECDHDemo.run() }
                ),
                Demo(
                    title: "Client P-256 key in the enclave",
                    description: "The client key lives in the Secure Enclave, the server uses a one-time P-256 key, then both directions encrypt",
                    mode: .secureEnclave,
                    run: { try ECDHDemo.secureEnclave() }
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
