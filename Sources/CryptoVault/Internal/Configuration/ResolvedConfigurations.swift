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
    let maximumMessageByteCount: Int

    init(_ configuration: Ed25519Configuration) throws {
        let byteCount = configuration.service.utf8.count
        guard (1...Self.maximumServiceByteCount).contains(byteCount),
              configuration.maximumMessageByteCount >= 1
        else {
            throw CryptoVaultError.invalidConfiguration
        }
        self.service = configuration.service
        self.requireHardware = configuration.requireHardware
        self.maximumMessageByteCount = configuration.maximumMessageByteCount
    }
}
