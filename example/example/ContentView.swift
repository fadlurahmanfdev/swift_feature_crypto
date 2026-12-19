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
        ),
        Feature(
            title: "AES-256-GCM round trip",
            description: "Encrypt and decrypt with a generated key",
            icon: "lock.rotation",
            code: .aesGCMRoundTrip
        ),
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
                let serviceIdentifer = "com.example.myapp"
                let keyIdentifier = "poc-key"
                
                var privateKeyData = try cryptoVault.loadKeyFromKeyChain(
                    keyIdentifier: keyIdentifier,
                    serviceIdentifier: serviceIdentifer,
                )
                
                var privateKey: SecureEnclave.P256.KeyAgreement.PrivateKey?
                
                if (privateKeyData != nil) {
                    print("masuk private key exist inside keychain")
                    privateKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                        dataRepresentation: privateKeyData!
                    )
                }
                
                if privateKeyData == nil {
                    print("masuk private key not exist inside keychain")
                    let generatedPrivateKey = try cryptoVault.generateSecureEnclaveKey()
                    print("masuk successfully generated private key from secure enclave")
                    try cryptoVault.saveKeyInsideKeyChain(
                        keyIdentifier: keyIdentifier,
                        serviceIdentifier: serviceIdentifer,
                        data: generatedPrivateKey.dataRepresentation,
                    )
                    print("masuk successfully save private key data representation to keychain")
                    privateKey = generatedPrivateKey
                }
                
                result = FeatureResult(
                    title: feature.title,
                    description: privateKey == nil
                        ? "No key available"
                        : "Secure Enclave key ready"
                )
            } catch {
                result = FeatureResult(title: feature.title, description: "Error: \(error)")
            }

        case .aesGCMRoundTrip:
            do {
                let cipher = AESGCMCipher(label: "example/v1/aes-demo")
                let key = AESGCMCipher.generateKey()
                let context = Data("demo-record-1".utf8)

                let payload = try cipher.encrypt(
                    Data("P4ssw0rd".utf8),
                    using: key,
                    keyID: 1,
                    context: context
                )
                let opened = try cipher.decrypt(
                    payload,
                    using: key,
                    expectedKeyID: 1,
                    context: context
                )

                // The same payload must not open under a different context.
                let wrongContextRejected = (try? cipher.decrypt(
                    payload,
                    using: key,
                    expectedKeyID: 1,
                    context: Data("demo-record-2".utf8)
                )) == nil

                result = FeatureResult(
                    title: feature.title,
                    description: """
                        Payload: \(payload.count) bytes
                        Round trip: \(String(data: opened, encoding: .utf8) ?? "?")
                        Wrong context rejected: \(wrongContextRejected)
                        """
                )
            } catch {
                result = FeatureResult(title: feature.title, description: "Error: \(error)")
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

