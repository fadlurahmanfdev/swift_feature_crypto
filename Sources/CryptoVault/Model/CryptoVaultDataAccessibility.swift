//
//  CryptoVaultDataAccessibility.swift
//  CryptoVault
//

import Foundation

/// When the Keychain lets the app read an item. Both levels keep the item on
/// this device: it never syncs and never moves to another device by backup.
/// The library offers nothing weaker.
///
/// Your app decides the level. The library has no default for it.
public enum CryptoVaultDataAccessibility: Sendable, Equatable {
    /// Readable only while the device is unlocked.
    case whenUnlockedThisDeviceOnly

    /// Readable from the first unlock after a restart, also while the device
    /// is locked again. Use it for work that runs in the background.
    case afterFirstUnlockThisDeviceOnly

    var attribute: CFString {
        switch self {
        case .whenUnlockedThisDeviceOnly: return kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        case .afterFirstUnlockThisDeviceOnly: return kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        }
    }
}
