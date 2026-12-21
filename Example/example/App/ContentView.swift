//
//  ContentView.swift
//  example
//
//  Created by Taufik Fadlurahman Fajari on 30/10/26.
//

import SwiftUI

/// The feature selection: one row per algorithm. A row opens the demos of
/// that algorithm, see AlgorithmView.swift.
struct ContentView: View {
    var body: some View {
        NavigationStack {
            List(Algorithm.all) { algorithm in
                NavigationLink {
                    AlgorithmView(algorithm: algorithm)
                } label: {
                    AlgorithmRow(algorithm: algorithm)
                }
            }
            .navigationTitle("Features")
            .navigationBarTitleDisplayMode(.large)
        }
    }
}

private struct AlgorithmRow: View {
    let algorithm: Algorithm

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: algorithm.icon)
                .font(.system(size: 20, weight: .medium))
                .frame(width: 28, alignment: .center)
                .padding(.top, 2)

            VStack(alignment: .leading, spacing: 4) {
                Text(algorithm.title)
                    .font(.body.weight(.semibold))
                Text(algorithm.description)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 6)
    }
}
