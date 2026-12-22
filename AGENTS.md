# Guidance for agents and contributors

CryptoVault is a Swift package built on CryptoKit. It implements the flow of each scheme and leaves the contract to the app. Read this before you add or change a scheme.

## Flow or contract?

For every value, key or rule, ask in this order:

1. Does the algorithm need it to run? A key, a nonce, a salt, an `info`, a length, a hash. Then the library owns it, or takes it as a parameter.
2. Does the skill file put it under Flow? Checks and steps that are the same in every app (key size, validation, nonce, uniform error). Then the library implements it.
3. Does the skill file put it under Best practice only? Labels, identifiers, layouts, lifetimes, limits, who plays which role, how each side proves who it is. Then it is the app's contract.

The test is what the algorithm needs to finish its process. A value it cannot run without belongs to the library, or the library takes it as a parameter. A value it does not need is the app's contract, and each app may choose it differently.

An example. The sealed form `nonce (12) | ciphertext (n) | tag (16)` is the output of AES-GCM, so the library owns it. A payload such as `version (1) | key ID (4) | nonce (12) | ciphertext | tag (16)` is a contract. AES-GCM needs neither the version nor the key ID. Another app may add a label or a device ID, or leave the version out. The library returns the sealed form and the app wraps it, as an app contract does in `Example/example/AES/AESContract.swift`.

A second example. Protecting a secret with a Secure Enclave key needs an enclave key, an encrypt call, a decrypt call and a place for bytes. The library offers each as its own type (`CryptoVaultECIES` holds the enclave key and has the encrypt and decrypt calls, `CryptoVaultKeychainDataStore` keeps the bytes) and `CryptoVaultSecureEnclaveKeyStore` composes them for opaque bytes: it creates the enclave key, encrypts, saves, loads and decrypts. It takes the secret as `Data` and never generates it, so the key of any algorithm fits. Making the secret, the account names, the stored layout, rotation and the retry rules are a flow, and a flow belongs to the app, as `AESDemo` in `Example/example/AES/AESDemo.swift` does. No type or function in `Sources/` may generate a secret, encrypt it and save it in one call.

A contract value never gets a default, a builder or a constant in `Sources/`. It lives in `Example/example/AES/AESContract.swift` or `ECDH/ECDHContract.swift`, where the example shows it and prints it.

When the library needs a value whose content is the app's choice (AES `aad`, HKDF `salt` and `info`, the bytes to sign), it takes the bytes as a parameter and passes them through unchanged.

## Keep the library role-neutral

The algorithm has no roles. Do not put sender, recipient, initiator, responder, client, server or ephemeral into a type name, a parameter name or a doc comment in `Sources/`. Name things by what they are: a key pair, a peer public key, an agreement. The roles belong to the app's contract and the example.

### Both halves, any party

- Every scheme exposes both halves of its algorithm: sign and verify, encrypt and decrypt, create a key pair and agree. A caller on either side finds what it needs.
- One public class per algorithm, named `CryptoVault<Algorithm>` (`CryptoVaultEd25519`, `CryptoVaultRSA`, `CryptoVaultHPKE`), holds every role of that algorithm. A role is never part of a type name. The half that needs no key of its own (verify, wrap, seal, encrypt to a public key) is `static`, so any party calls it without creating a key. The half that needs a key is an instance method. Supporting value types are named `CryptoVault<Algorithm><Thing>` (`CryptoVaultEd25519Configuration`, `CryptoVaultECDHAgreement`). Only public types carry the prefix. Internal types keep their names.
- When one service needs two keys for two jobs, the class keeps two slots with their own calls and their own wrapping keys, as `CryptoVaultRSA` does for signing and unwrapping. One key never does both jobs.
- One key type serves every role. The type does not know whether the key is ephemeral, one-time or registered. Lifetime and storage belong to the app.
- A type that exists for one side of the algorithm, such as the key store behind a signing key, is named for what it does and never for who calls it.
- Add a test where two parties swap roles and still agree or verify.

## Layers

Dependencies point down only. A lower layer never imports or names a higher one.

| Layer | Types | Owns |
|-------|-------|------|
| App (the Example only) | `AESContract`, `Ed25519Contract`, `ECDSAContract`, `ECDHContract`, `HPKEContract`, `RSAContract` | Flows, labels, key IDs, account names, rotation, payloads, limits, policy |
| Schemes with key custody | `CryptoVaultEd25519`, `CryptoVaultECDSA`, `CryptoVaultRSA`, `CryptoVaultECDH`, `CryptoVaultSecureEnclaveKeyStore` | The scheme's flow, the life of its key, and its static halves (verify, wrap) |
| Key custody | `CryptoVaultECIES` (with its static `encrypt`), `CryptoVaultKeychainDataStore`, internal `WrappingKeyVault`, `KeychainRecordStore` | Where key bytes live and how they are protected at rest |
| Primitives | `CryptoVaultAES`, `CryptoVaultX25519`, `CryptoVaultHPKE` | The algorithm, strict checks, one uniform error |

Files live in a folder per scheme inside each layer folder: `Sources/CryptoVault/API/<Scheme>/`, `Configuration/<Scheme>/`, `Model/<Scheme>/` and `Tests/CryptoVaultTests/API/<Scheme>/`, for example `API/RSA/CryptoVaultRSA.swift`. A new scheme adds its own folder. Types shared by several schemes (`CryptoVaultKeyProtection`, `CryptoVaultUserAuthentication`, `CryptoVaultDataAccessibility`) stay at the root of `Model/`, and `Internal/` stays flat.

## SOLID in this package

- Single responsibility: a type does one job. `CryptoVaultECIES` protects bytes, `CryptoVaultKeychainDataStore` keeps bytes, `CryptoVaultAES` encrypts. A vault that signs, wraps and stores is three types.
- Open and closed: a new scheme adds types that compose the existing vaults and stores. It does not edit `CryptoVaultECIES`, `CryptoVaultKeychainDataStore` or another scheme.
- Liskov: every `CryptoVaultSecureDataStore` passes `SecureDataStoreConformance` (no overwrite, a missing account is `nil`, delete is idempotent, services are isolated). Add the conformance test to every new store.
- Interface segregation: protocols stay small (`CryptoVaultSecureDataStore` has three methods). A scheme class offers only the calls of its own algorithm, the internal vault protocols (`SeedVault`, `ECDSAKeyStore`, `RSAKeyVault`) stay small, and a store never sees keys.
- Dependency inversion: a public type that needs the Keychain or the Secure Enclave takes it as an internal protocol (`SeedVault`, `ECDSAKeyStore`, `WrappingKeyVault`) through an internal `init(configuration:vault:)`. Unit tests inject an in-memory double and run without a device.

## Hardware and software keys

- The Secure Enclave holds P-256 keys only, created inside the chip and never exported. It cannot hold an AES key, an Ed25519 seed or an RSA key. Use the enclave key directly when the job is P-256 signing or agreement. For every other key, wrap it with an enclave P-256 key and store only the wrapped bytes.
- A device without a Secure Enclave gets a non-extractable software wrapping key and the level `CryptoVaultKeyProtection.software`. The library reports the level and never hides it. `requireHardware` is the app's choice.
- A user authentication level needs the enclave. A software key cannot ask the user, so creation fails with `hardwareUnavailable`.
- Keychain tags of wrapping keys are fixed (`<service>.ed25519.wrap`, `<service>.ecdsa-p256.wrap`, `<service>.wrapping-key.wrap`, `<service>.rsa-signing.wrap`, `<service>.rsa-unwrapping.wrap`). Renaming one orphans every key already installed. `KeychainWrappingKeyVaultTests.testTagsAreFixed` and `StoredRSAKeyRecordTests.testTheWrappingKeyTagsAreFixed` pin them.
- Keychain items stay on this device and never sync. The library offers no weaker level.
- A cancelled user prompt is `userAuthenticationFailed`, never `keyUnavailable`. The first means ask again, the second means the key is lost.
- Every wrapping call has its other half public: `CryptoVaultECIES.encrypt` for any party with the public key, `CryptoVaultECIES.decrypt` for the holder of the private key.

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
- Each scheme has both halves public (sign and verify, encrypt and decrypt, create a key pair and agree, wrap and unwrap).
- No type in `Sources/` chains generate, wrap and save. Each store passes the conformance test, and the wrapping key tags match the pinned test.
- `Tests/CryptoVaultTests/Internal` Keychain tests need a host with a Keychain entitlement. A hostless `xcodebuild test` on the Simulator fails them with `storageFailed` before and after any change, so run the Example and read its logs to check the Keychain path.
- README, CHANGELOG and the DocC page match the code.
