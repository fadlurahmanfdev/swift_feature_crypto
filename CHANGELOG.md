# Changelog

## Unreleased

### Added
- `Ed25519Signer` (`generateKey`, `keyInfo`, `sign`, `deleteKey`; `sign` returns the raw 64-byte signature) and the strict verification profile (S below the group order, no small-order or non-canonical points). The seed is wrapped by a Secure Enclave key (software wrapping key where there is none) and never stored in the clear.
- `Vectors/ed25519-v1.json`, generated with OpenSSL.
- Swift Package (`Package.swift`, iOS 16 / macOS 13) with a test target.
- `AESGCMCipher`: AES-256-GCM encrypt and decrypt of `nonce | ciphertext | tag` with caller-supplied `aad`. No label, key ID or version is added: the contract belongs to the app.
- `CryptoVaultError`.
- `Vectors/aes-gcm-v1.json`: shared test vectors (NIST primitive vectors, sealed vectors, negative vectors).
- Example app features: AES-GCM round trip and Ed25519 signing. `Example/example/AppContract.swift` shows an app-owned contract (service name, key ID, size limit, freshness window, signed-message layout, label, payload envelope).

### Changed
- `Ed25519Signer` no longer takes a key ID. `generateKey()`, `keyInfo()`, `sign(_:)` and `deleteKey()` act on the one key named by `Ed25519Configuration.service`, and `Ed25519KeyInfo` has no `keyID`. CryptoKit does not need a key ID, and its width and format are the app's contract. To keep several keys, create a signer per service.
- The message size limit is now `Ed25519Configuration.maximumMessageByteCount` (default 1 MiB, minimum 1). `Ed25519Signer.maximumMessageByteCount` is gone.
- Documentation and the DocC overview now describe each method in two parts: what the library does (the flow) and what the app decides (the contract).
- Sources moved to `Sources/CryptoVault` with `API`, `Model`, `Exception`, `Configuration` and `Internal` folders. The example app is now `Example/`.

### Removed
- The `CryptoVault` class (Secure Enclave key agreement and Keychain helpers), `KeyError`, and the old Xcode framework project.
- The old ECDH hybrid `encrypt` / `decrypt` and `generateDataEncryptionKey` from `CryptoVault`. HPKE will replace them later.
