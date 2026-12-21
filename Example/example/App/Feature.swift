//
//  Feature.swift
//  example
//
//  Created by Taufik Fadlurahman Fajari on 30/10/26.
//

enum FeatureType: Hashable {
    case aesHappy
    case aesWrongKey
    case aesWrapped
    case aesWrappedRejected
    case ed25519SignVerify
    case ecdsaSignVerify
    case ecdsaRejected
    case ecdh
    case hpke
    case hpkeReplay
    case rsaWrap
    case rsaWrapRejected
    case rsaSignVerify
    case rsaSignRejected
}

struct Feature: Hashable, Identifiable {
    var id: FeatureType { code }

    let title: String
    let description: String
    let icon: String
    let code: FeatureType
}
