//
//  AlgorithmView.swift
//  example
//
//  The demos of one algorithm, grouped by mode. A tap runs the demo off the
//  main thread, because RSA key generation takes a moment, and shows the log
//  in a sheet.
//

import SwiftUI

struct DemoResult: Identifiable {
    let id = UUID()
    let title: String
    let text: String
}

struct AlgorithmView: View {
    let algorithm: Algorithm

    @State private var result: DemoResult?
    @State private var isRunning = false

    var body: some View {
        List {
            ForEach(DemoMode.allCases, id: \.self) { mode in
                let demos = algorithm.demos.filter { $0.mode == mode }
                if !demos.isEmpty {
                    Section(mode.rawValue) {
                        ForEach(demos) { demo in
                            Button {
                                run(demo)
                            } label: {
                                DemoRow(demo: demo)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
        }
        .navigationTitle(algorithm.title)
        .navigationBarTitleDisplayMode(.inline)
        .overlay {
            if isRunning {
                ProgressView("Working. RSA key generation takes a moment.")
                    .padding(20)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
            }
        }
        .disabled(isRunning)
        .sheet(item: $result) { result in
            ResultSheet(result: result)
                .presentationDetents([.medium, .large])
                .presentationDragIndicator(.visible)
        }
    }

    private func run(_ demo: Demo) {
        isRunning = true
        Task {
            let outcome = await Task.detached { Result { try demo.run() } }.value
            isRunning = false
            switch outcome {
            case .success(let text):
                result = DemoResult(title: demo.title, text: text)
            case .failure(let error):
                result = DemoResult(title: demo.title, text: "Error: \(error)")
            }
        }
    }
}

private struct DemoRow: View {
    let demo: Demo

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(demo.title)
                .font(.body.weight(.semibold))
                .foregroundStyle(.primary)
            Text(demo.description)
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .multilineTextAlignment(.leading)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 6)
        .contentShape(Rectangle())
    }
}

private struct ResultSheet: View {
    let result: DemoResult

    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Result")
                .font(.title2.weight(.semibold))

            ScrollView {
                VStack(alignment: .leading, spacing: 6) {
                    Text(result.title)
                        .font(.headline)
                    Text(result.text)
                        .font(.body)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            Button("Done") { dismiss() }
                .frame(maxWidth: .infinity)
                .buttonStyle(.borderedProminent)
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }
}
