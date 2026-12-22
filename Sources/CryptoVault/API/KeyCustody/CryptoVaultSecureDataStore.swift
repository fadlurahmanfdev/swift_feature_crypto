//
//  CryptoVaultSecureDataStore.swift
//  CryptoVault
//

import Foundation

/// A place that keeps opaque bytes under an account name. It knows nothing
/// about keys, wrapping or layouts.
///
/// ## What the library does (the flow)
///
/// `CryptoVaultKeychainDataStore` is the library's implementation. Every conforming store
/// follows the same rules, and the package tests run one conformance suite
/// against each of them:
/// - `save` never overwrites. A second `save` to the same account throws
///   `CryptoVaultError.keyAlreadyExists`.
/// - `load` returns `nil` for an account that holds nothing.
/// - `delete` of an account that holds nothing is not an error.
/// - Two stores with different services never see each other's accounts.
///
/// ## What your app decides (the contract)
///
/// The account names, what the bytes mean, the order in which you generate,
/// wrap, save and load, and how you rotate. Inject your own store if you keep
/// bytes somewhere else.
public protocol CryptoVaultSecureDataStore: Sendable {
    /// Keeps `data` under `account`.
    ///
    /// - Throws: `keyAlreadyExists` if the account already holds bytes, or
    ///   `storageFailed`.
    func save(_ data: Data, account: String) throws

    /// - Returns: The bytes, or `nil` if the account holds nothing.
    /// - Throws: `storageFailed`.
    func load(account: String) throws -> Data?

    /// Removes the bytes. A missing account is not an error.
    func delete(account: String) throws
}
