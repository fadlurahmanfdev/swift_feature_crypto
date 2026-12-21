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
            title: "AES: happy flow",
            description: "Encrypt and decrypt with the same key",
            icon: "lock.rotation",
            code: .aesHappy
        ),
        Feature(
            title: "AES: wrong key",
            description: "Decrypt with another key and see it fail",
            icon: "lock.slash",
            code: .aesWrongKey
        ),
        Feature(
            title: "AES key in the Secure Enclave",
            description: "Wrap an AES key with a P-256 key, save it, load it and unwrap it",
            icon: "key.horizontal",
            code: .aesWrapped
        ),
        Feature(
            title: "AES key: rejected cases",
            description: "Changed byte, bad public key, wrong key ID and a lost wrapping key",
            icon: "key.slash",
            code: .aesWrappedRejected
        ),
        Feature(
            title: "Ed25519: sign and verify",
            description: "Sign a message, then verify it with the public key",
            icon: "checkmark.shield",
            code: .ed25519SignVerify
        ),
        Feature(
            title: "ECDSA P-256: sign and verify",
            description: "Enroll a key, log in with it, then swap roles",
            icon: "signature",
            code: .ecdsaSignVerify
        ),
        Feature(
            title: "ECDSA P-256: rejected signatures",
            description: "Change a byte, use another key or encoding, replay a challenge",
            icon: "xmark.shield",
            code: .ecdsaRejected
        ),
        Feature(
            title: "ECDH: ephemeral and recipient keys",
            description: "Agree on keys, then encrypt both ways",
            icon: "arrow.left.arrow.right",
            code: .ecdh
        ),
        Feature(
            title: "HPKE: encrypt to a public key",
            description: "Seal to a one-time public key, then open with its key pair",
            icon: "envelope.badge.shield.half.filled",
            code: .hpke
        ),
        Feature(
            title: "HPKE: replayed challenge",
            description: "Send the same payload twice and see the second one fail",
            icon: "arrow.triangle.2.circlepath",
            code: .hpkeReplay
        ),
    ]
    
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
        do {
            let text: String
            switch feature.code {
            case .aesHappy: text = try Demos.aesHappy()
            case .aesWrongKey: text = try Demos.aesWrongKey()
            case .aesWrapped: text = try WrappedKeyDemo.run()
            case .aesWrappedRejected: text = try WrappedKeyDemo.rejected()
            case .ed25519SignVerify: text = try Demos.ed25519SignVerify()
            case .ecdsaSignVerify: text = try Demos.ecdsaSignVerify()
            case .ecdsaRejected: text = try Demos.ecdsaRejected()
            case .ecdh: text = try Demos.ecdh()
            case .hpke, .hpkeReplay:
                // CryptoKit HPKE needs iOS 17, and the app still targets iOS 16.
                guard #available(iOS 17.0, macOS 14.0, *) else {
                    result = FeatureResult(title: feature.title, description: "HPKE needs iOS 17 or later.")
                    return
                }
                text = try feature.code == .hpke ? Demos.hpke() : Demos.hpkeReplay()
            }
            result = FeatureResult(title: feature.title, description: text)
        } catch {
            result = FeatureResult(title: feature.title, description: "Error: \(error)")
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
                
                ScrollView {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(result.title)
                            .font(.headline)

                        Text(result.description)
                            .font(.body)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                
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

