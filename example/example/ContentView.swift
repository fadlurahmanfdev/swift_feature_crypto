//
//  ContentView.swift
//  example
//
//  Created by Taufik Fadlurahman Fajari on 30/10/26.
//

import CryptoKit
import SwiftUI
import CryptoVault

struct FeatureResult: Identifiable {
    let id = UUID()
    let title: String
    let description: String
}

struct ContentView: View {
    private let features: [Feature] = [
        Feature(
            title: "Generate Secure Enclave Key",
            description: "Generate Secure Enclave Key",
            icon: "checkmark.shield",
            code: .generateSecureEnclaveKey
        )
    ]
    
    private let cryptoVault = CryptoVault()
    
    private let exampleKey = "example-login-key-2"
    @State private var domainState: String = "-"
    @State private var result: FeatureResult?
    
    var body: some View {
        NavigationStack {
            List(features) { feature in
                Button {
                    handle(feature)
                } label: {
                    FeatureRow(feature: feature)
                }
                .buttonStyle(.plain)
            }
            .navigationTitle("Features")
            .navigationBarTitleDisplayMode(.large)
            .sheet(item: $result) { result in
                FeatureResultSheet(result: result)
                    .presentationDetents([.medium])
                    .presentationDragIndicator(.visible)
            }
        }
    }
    
    private func handle(_ feature: Feature) {
        switch feature.code {
        case .generateSecureEnclaveKey:
            do {
//                let privateKey = try cryptoVault.generateSecureEnclaveKey()
//                try cryptoVault.saveKeyInsideKeyChain(privateKey.dataRepresentation)
//                
//                let symmetricKey = cryptoVault.generateDataEncryptionKey()
//                let encryptedData = try cryptoVault.encrypt(
//                    plainText: Data("P4ssw0rd".utf8),
//                    privateKey: privateKey,
//                    dataEncryptionKey: symmetricKey,
//                )
//                print("masuk encrypted data \(encryptedData.base64EncodedString())")
//                let decryptedData = try cryptoVault.decrypt(
//                    encryptedData: encryptedData,
//                    privateKey: privateKey,
//                )
            } catch {
                
            }
        }
    }
    
    struct FeatureRow: View {
        let feature: Feature
        
        var body: some View {
            HStack(alignment: .top, spacing: 14) {
                Image(systemName: feature.icon)
                    .font(.system(size: 20, weight: .medium))
                    .foregroundStyle(.primary)
                    .frame(width: 28, alignment: .center)
                    .padding(.top, 2)
                
                VStack(alignment: .leading, spacing: 4) {
                    Text(feature.title)
                        .font(.body.weight(.semibold))
                        .foregroundStyle(.primary)
                        .multilineTextAlignment(.leading)
                    
                    Text(feature.description)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.leading)
                }
                
                Spacer(minLength: 0)
            }
            .padding(.vertical, 8)
            .contentShape(Rectangle())
        }
    }
    
    struct FeatureResultSheet: View {
        let result: FeatureResult
        
        @Environment(\.dismiss) private var dismiss
        
        var body: some View {
            VStack(alignment: .leading, spacing: 16) {
                Text("Result")
                    .font(.title2.weight(.semibold))
                
                VStack(alignment: .leading, spacing: 6) {
                    Text(result.title)
                        .font(.headline)
                    
                    Text(result.description)
                        .font(.body)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                
                Spacer()
                
                Button("Done") {
                    dismiss()
                }
                .frame(maxWidth: .infinity)
                .buttonStyle(.borderedProminent)
            }
            .padding(24)
            .frame(
                maxWidth: .infinity,
                maxHeight: .infinity,
                alignment: .topLeading
            )
        }
    }
}

