//
//  AESContract.swift
//  example
//
//  This file is the example app's own contract for AES-GCM. CryptoVault does
//  not know any of it: the library generates the key, picks the nonce and
//  seals the bytes it is given. This app decides the label, the key ID and the
//  layout of the payload, see Shared/DemoEnvelope.swift.
//
//  AESDemo.swift runs the flow with the library.
//

import Foundation

/// The values this app picked for AES. Another app can pick others.
enum AESContract {
    /// The label of the AES demo flow. It goes into the authenticated data.
    static let demoLabel = "example/v1/aes-demo"

    /// The ID of the demo key. It goes into the payload header and the authenticated data.
    static let demoKeyID: UInt32 = 1
}
