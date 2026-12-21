//
//  ResolvedP256AgreementConfiguration.swift
//  CryptoVault
//

import Foundation

struct ResolvedP256AgreementConfiguration: Sendable, Equatable {
    let service: String
    let requireHardware: Bool

    init(_ configuration: P256AgreementConfiguration) throws {
        let byteCount = configuration.service.utf8.count
        guard (1...ResolvedEd25519Configuration.maximumServiceByteCount).contains(byteCount) else {
            throw CryptoVaultError.invalidConfiguration
        }
        self.service = configuration.service
        self.requireHardware = configuration.requireHardware
    }
}
