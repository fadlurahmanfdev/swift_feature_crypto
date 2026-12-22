//
//  ResolvedConfigurations.swift
//  CryptoVault
//
//  Public configuration is validated and converted once, here, at the
//  boundary. The implementation never reads raw consumer input.
//

import Foundation

enum ResolvedEd25519Configuration {
    static let maximumServiceByteCount = 128
}

struct ResolvedECDSAConfiguration: Sendable, Equatable {
    let service: String
    let requireHardware: Bool
    let maximumMessageByteCount: Int
    let format: CryptoVaultECDSAFormat

    init(_ configuration: CryptoVaultECDSAConfiguration) throws {
        let byteCount = configuration.service.utf8.count
        guard (1...ResolvedEd25519Configuration.maximumServiceByteCount).contains(byteCount),
              configuration.maximumMessageByteCount >= 1
        else {
            throw CryptoVaultError.invalidConfiguration
        }
        self.service = configuration.service
        self.requireHardware = configuration.requireHardware
        self.maximumMessageByteCount = configuration.maximumMessageByteCount
        self.format = configuration.format
    }
}
