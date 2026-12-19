//
//  ResolvedConfigurations.swift
//  CryptoVault
//
//  Public configuration is validated and converted once, here, at the
//  boundary. The implementation never reads raw consumer input.
//

import Foundation

struct ResolvedEd25519Configuration: Sendable, Equatable {
    static let maximumServiceByteCount = 128

    let service: String
    let requireHardware: Bool

    init(_ configuration: Ed25519Configuration) throws {
        let byteCount = configuration.service.utf8.count
        guard (1...Self.maximumServiceByteCount).contains(byteCount) else {
            throw CryptoVaultError.invalidConfiguration
        }
        self.service = configuration.service
        self.requireHardware = configuration.requireHardware
    }
}

struct ResolvedSignedMessage: Sendable, Equatable {
    static let maximumLabelByteCount = Int(UInt16.max)

    let label: Data
    let keyID: UInt32
    let identifier: Data
    let challenge: Data
    let timestamp: UInt64
    let content: Data

    init(_ configuration: SignedMessageConfiguration) throws {
        let label = Data(configuration.label.utf8)
        guard (1...Self.maximumLabelByteCount).contains(label.count),
              !configuration.identifier.isEmpty,
              !configuration.challenge.isEmpty
        else {
            throw CryptoVaultError.invalidConfiguration
        }

        let seconds = configuration.timestamp.timeIntervalSince1970.rounded(.down)
        guard seconds >= 0, seconds < Double(UInt64.max) else {
            throw CryptoVaultError.invalidConfiguration
        }

        self.label = label
        self.keyID = configuration.keyID
        self.identifier = configuration.identifier
        self.challenge = configuration.challenge
        self.timestamp = UInt64(seconds)
        self.content = configuration.content
    }
}
