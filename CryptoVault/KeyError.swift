//
//  KeyError.swift
//  CryptoVault
//
//  Created by Taufik Fadlurahman Fajari on 31/10/26.
//

import Foundation

public enum KeyError: Error {
    case secureEnclaveUnavailable
    case invalidData
    case keychain(OSStatus)
}
