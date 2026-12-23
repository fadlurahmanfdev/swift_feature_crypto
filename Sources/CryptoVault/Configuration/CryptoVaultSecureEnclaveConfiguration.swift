//
//  CryptoVaultSecureEnclaveConfiguration.swift
//  CryptoVault
//

import Foundation

/// Settings for the Secure Enclave keys made by `CryptoVaultECIES`,
/// `CryptoVaultECDSA` and `CryptoVaultECDH`. They apply when a key is created
/// and stay with that key.
public struct CryptoVaultSecureEnclaveConfiguration: Sendable, Equatable {
    /// What using a new key asks of the user. Any level other than `.none`
    /// needs `NSFaceIDUsageDescription` in the app's Info.plist for Face ID.
    public var userAuthentication: CryptoVaultUserAuthentication

    public init(userAuthentication: CryptoVaultUserAuthentication = .none) {
        self.userAuthentication = userAuthentication
    }
}
