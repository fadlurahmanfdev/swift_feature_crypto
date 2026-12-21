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
                    title: "Key in memory",
                    description: "Make a key, seal a record, open it",
                    mode: .software,
                    run: { try AESDemo.software() }
                ),
                Demo(
                    title: "Key encrypted by the enclave",
                    description: "Save the AES key in the Keychain, encrypted to a P-256 enclave key, load and use it",
                    mode: .secureEnclave,
                    run: { try AESDemo.secureEnclave() }
                ),
            ]
        ),
        Algorithm(
            title: "RSA",
            description: "Sign a login and wrap a key between client and server",
            icon: "lock.doc",
            demos: [
                Demo(
                    title: "Client and server keys in memory",
                    description: "Enroll, sign and verify with PSS, wrap an AES key both ways with OAEP",
                    mode: .software,
                    run: { try RSADemo.software() }
                ),
                Demo(
                    title: "Client key wrapped by the enclave",
                    description: "The same flow, with the client RSA key wrapped by a P-256 enclave key",
                    mode: .secureEnclave,
                    run: { try RSADemo.secureEnclave() }
                ),
            ]
        ),
        Algorithm(
            title: "Ed25519",
            description: "Sign a login on the client, verify it on the server",
            icon: "checkmark.shield",
            demos: [
                Demo(
                    title: "Client key in memory",
                    description: "Enroll a key, sign a login, verify it",
                    mode: .software,
                    run: { try Ed25519Demo.software() }
                ),
                Demo(
                    title: "Client seed wrapped by the enclave",
                    description: "The same flow, with the Ed25519 seed wrapped by a P-256 enclave key",
                    mode: .secureEnclave,
                    run: { try Ed25519Demo.secureEnclave() }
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
            description: "Encrypt to a one-time server public key",
            icon: "envelope.badge.shield.half.filled",
            demos: [
                Demo(
                    title: "One-time key pair in memory",
                    description: "Seal to the server's one-time public key, then open with its key pair",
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
