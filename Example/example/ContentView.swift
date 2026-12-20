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
            title: "Ed25519 sign",
            description: "Create a wrapped key and sign a message",
            icon: "checkmark.shield",
            code: .ed25519Sign
        ),
        Feature(
            title: "AES-256-GCM round trip",
            description: "Encrypt and decrypt with a generated key",
            icon: "lock.rotation",
            code: .aesGCMRoundTrip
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
        switch feature.code {
        case .ed25519Sign:
            do {
                // The service name and the size limit are this app's own
                // choices, see AppContract.swift.
                let signer = try Ed25519Signer(configuration: Ed25519Configuration(
                    service: AppContract.loginService,
                    maximumMessageByteCount: AppContract.loginMaximumMessageByteCount
                ))
                let info = try signer.keyInfo() ?? signer.generateKey()

                // The message layout and the label are this app's own contract,
                // see AppContract.swift. The library signs these bytes unchanged.
                let message = LoginSignedMessage.build(
                    keyID: AppContract.loginKeyID,
                    identifier: AppContract.demoIdentifier,
                    challenge: AppContract.demoChallenge,
                    timestamp: Date()
                )
                let signature = try signer.sign(message)
                let payload = LoginSignedMessage.payload(keyID: AppContract.loginKeyID, signature: signature)

                result = FeatureResult(
                    title: feature.title,
                    description: """
                        Protection: \(info.protection)
                        Public key: \(info.publicKey.base64EncodedString())
                        Signature: \(signature.count) bytes (app payload: \(payload.count) bytes)
                        """
                )
            } catch {
                result = FeatureResult(title: feature.title, description: "Error: \(error)")
            }

        case .aesGCMRoundTrip:
            do {
                // The envelope (version, key ID, label, aad) is this app's own
                // contract, see AppContract.swift. The library seals nonce | ciphertext | tag.
                let envelope = DemoEnvelope(label: AppContract.demoAESLabel)
                let key = AESGCMCipher.generateKey()
                let context = Data("demo-record-1".utf8)

                let payload = try envelope.seal(Data("P4ssw0rd".utf8), using: key, keyID: 1, context: context)
                let opened = try envelope.open(payload, using: key, expectedKeyID: 1, context: context)
                let wrongContextRejected = (try? envelope.open(
                    payload, using: key, expectedKeyID: 1, context: Data("demo-record-2".utf8)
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

