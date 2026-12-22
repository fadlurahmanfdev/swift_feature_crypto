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
