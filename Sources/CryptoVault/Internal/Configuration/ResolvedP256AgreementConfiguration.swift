//
//  ResolvedP256AgreementConfiguration.swift
//  CryptoVault
//

import Foundation

struct ResolvedP256AgreementConfiguration: Sendable, Equatable {
    let service: String
    let requireHardware: Bool
    let publicKeyEncoding: CryptoVaultECDHPublicKeyEncoding

    init(_ configuration: CryptoVaultECDHConfiguration) throws {
        let byteCount = configuration.service.utf8.count
        guard (1...ResolvedEd25519Configuration.maximumServiceByteCount).contains(byteCount) else {
            throw CryptoVaultError.invalidConfiguration
        }
        self.service = configuration.service
        self.requireHardware = configuration.requireHardware
        self.publicKeyEncoding = configuration.publicKeyEncoding
    }
}
