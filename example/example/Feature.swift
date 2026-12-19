//
//  Feature.swift
//  example
//
//  Created by Taufik Fadlurahman Fajari on 30/10/26.
//

enum FeatureType: Hashable {
    case generateSecureEnclaveKey
    case aesGCMRoundTrip
}

struct Feature: Hashable, Identifiable {
    var id: FeatureType { code }

    let title: String
    let description: String
    let icon: String
    let code: FeatureType
}
