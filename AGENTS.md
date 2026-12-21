# Guidance for agents and contributors

CryptoVault is a Swift package built on CryptoKit. It implements the flow of each scheme and leaves the contract to the app. Read this before you add or change a scheme.

## Flow or contract?

For every value, key or rule, ask in this order:

1. Does the algorithm need it to run? A key, a nonce, a salt, an `info`, a length, a hash. Then the library owns it, or takes it as a parameter.
2. Does the skill file put it under Flow? Checks and steps that are the same in every app (key size, validation, nonce, uniform error). Then the library implements it.
3. Does the skill file put it under Best practice only? Labels, identifiers, layouts, lifetimes, limits, who plays which role, how each side proves who it is. Then it is the app's contract.

The test is what the algorithm needs to finish its process. A value it cannot run without belongs to the library, or the library takes it as a parameter. A value it does not need is the app's contract, and each app may choose it differently.

An example. The sealed form `nonce (12) | ciphertext (n) | tag (16)` is the output of AES-GCM, so the library owns it. A payload such as `version (1) | key ID (4) | nonce (12) | ciphertext | tag (16)` is a contract. AES-GCM needs neither the version nor the key ID. Another app may add a label or a device ID, or leave the version out. The library returns the sealed form and the app wraps it, as `DemoEnvelope` in `Example/example/AppContract.swift` does.

A contract value never gets a default, a builder or a constant in `Sources/`. It lives in `Example/example/AppContract.swift` or `ECDHContract.swift`, where the example shows it and prints it.

When the library needs a value whose content is the app's choice (AES `aad`, HKDF `salt` and `info`, the bytes to sign), it takes the bytes as a parameter and passes them through unchanged.

## Keep the library role-neutral

The algorithm has no roles. Do not put sender, recipient, initiator, responder, client, server or ephemeral into a type name, a parameter name or a doc comment in `Sources/`. Name things by what they are: a key pair, a peer public key, an agreement. The roles belong to the app's contract and the example.

### Both halves, any party

- Every scheme exposes both halves of its algorithm: sign and verify, encrypt and decrypt, create a key pair and agree. A caller on either side finds what it needs.
- One key type serves every role. The type does not know whether the key is ephemeral, one-time or registered. Lifetime and storage belong to the app.
- A type that exists for one side of the algorithm, such as the key store of a signer, is named for what it does and never for who calls it.
- Add a test where two parties swap roles and still agree or verify.

## Conventions

- Each public type has a doc comment with two parts: "What the library does (the flow)" and "What your app decides (the contract)".
- Failures caused by untrusted input throw one error case with no detail. Failures of the caller's own key operations get their own cases.
- Validate once, at the boundary. Convert public configuration into an internal type.
- Vector files in `Vectors/` hold known answers from an outside source (an RFC, NIST, OpenSSL). Do not generate expected values with this package. Every platform must pass the same file.
- Every scheme has failure-case tests: wrong key, changed byte, wrong length, wrong context.
- Swift cannot zero `Data` or `SymmetricKey`. Say so in the doc comment and keep secrets in the narrowest scope.
- Prose in docs, comments, the README and the CHANGELOG is plain: no contrast framing, no closing one-liners, no dashes as connectors, no bold labels. Chat replies can be terse.

## Where the rules come from

The `cryptography` skill holds one practice file per scheme (AES, Ed25519, ECDSA P-256, ECDH and HKDF, HPKE, RSA) and a platform file per language. Read the practice file for the scheme and `platforms/swift.md` before you write code. If the skill has a TODO for a platform behavior, confirm it with a test before you rely on it.

## Checks before you finish

- `swift test` passes.
- The example builds: `xcodebuild -project Example/example.xcodeproj -scheme example -destination 'generic/platform=iOS Simulator' build`. Revert any `project.pbxproj` reordering that Xcode makes.
- `grep -riE "sender|recipient|initiator|responder|ephemeral" Sources/` finds role words only where a doc comment explains a use.
- Each scheme has both halves public (sign and verify, encrypt and decrypt, create a key pair and agree).
- README, CHANGELOG and the DocC page match the code.
