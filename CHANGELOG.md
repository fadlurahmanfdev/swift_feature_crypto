# Changelog

## Unreleased

### Added
- `Ed25519Verifier.verify(_:for:publicKey:)`: any party can check an Ed25519 signature with the same strict profile the signer uses on its own signatures. It throws the new `CryptoVaultError.verificationFailed` for every failure. `Vectors/ed25519-v1.json` now also drives the public verifier tests.
- `AGENTS.md` explains the split with an example (the sealed form belongs to the library, a payload with a version and a key ID belongs to the app) and adds the rule that every scheme exposes both halves to any party.
- Example app: four features with logs of the important steps (AES happy flow, AES with a wrong key, Ed25519 sign and verify, X25519 agreement with an ephemeral and a one-time key pair).
- `X25519KeyPair` and `X25519KeyAgreement`: X25519 key agreement with HKDF-SHA256 for either party of an exchange. The library does not know the roles. A key pair is created from a secure random source, its private key is never exposed, and it agrees once. `agree(with:)` rejects a peer key that is not 32 bytes or cannot be decoded, and an all-zero shared secret. `deriveKey(salt:info:)` returns a 32-byte `SymmetricKey` for `AESGCMCipher`. Salt and `info` pass through unchanged, so the label, the `info` layout, the roles and the purposes belong to the app. Failures throw the new `CryptoVaultError.keyAgreementFailed`.
- `Vectors/ecdh-hkdf-v1.json` (RFC 7748 and RFC 5869 answers, keys derived with OpenSSL and checked from both sides, rejected peer keys) and its tests.
- Example app feature "X25519 key agreement". `Example/example/ECDHContract.swift` holds the app's contract (label, salt, `info` and `aad` layouts, purposes, payload, challenge lifetime, message limit). `ECDHDemo.swift` runs the sender and the server role with the library.
- `AGENTS.md` and `CLAUDE.md`: the rule for what belongs to the library and what belongs to the app.
- `Ed25519Signer` (`generateKey`, `keyInfo`, `sign`, `deleteKey`; `sign` returns the raw 64-byte signature) and the strict verification profile (S below the group order, no small-order or non-canonical points). The seed is wrapped by a Secure Enclave key (software wrapping key where there is none) and never stored in the clear.
- `Vectors/ed25519-v1.json`, generated with OpenSSL.
- Swift Package (`Package.swift`, iOS 16 / macOS 13) with a test target.
- `AESGCMCipher`: AES-256-GCM encrypt and decrypt of `nonce | ciphertext | tag` with caller-supplied `aad`. No label, key ID or version is added: the contract belongs to the app.
- `CryptoVaultError`.
- `Vectors/aes-gcm-v1.json`: shared test vectors (NIST primitive vectors, sealed vectors, negative vectors).
- Example app features: AES-GCM round trip and Ed25519 signing. `Example/example/AppContract.swift` shows an app-owned contract (service name, key ID, size limit, freshness window, signed-message layout, label, payload envelope).

### Changed
- Doc comments of `Ed25519Signer`, `Ed25519KeyInfo` and `KeyProtection` no longer name a sender, a recipient or a server. The `X25519KeyPair` doc says a pair lives in memory only.
- `Ed25519Signer` no longer takes a key ID. `generateKey()`, `keyInfo()`, `sign(_:)` and `deleteKey()` act on the one key named by `Ed25519Configuration.service`, and `Ed25519KeyInfo` has no `keyID`. CryptoKit does not need a key ID, and its width and format are the app's contract. To keep several keys, create a signer per service.
- The message size limit is now `Ed25519Configuration.maximumMessageByteCount` (default 1 MiB, minimum 1). `Ed25519Signer.maximumMessageByteCount` is gone.
- Documentation and the DocC overview now describe each method in two parts: what the library does (the flow) and what the app decides (the contract).
- Sources moved to `Sources/CryptoVault` with `API`, `Model`, `Exception`, `Configuration` and `Internal` folders. The example app is now `Example/`.

### Removed
- The `CryptoVault` class (Secure Enclave key agreement and Keychain helpers), `KeyError`, and the old Xcode framework project.
- The old ECDH hybrid `encrypt` / `decrypt` and `generateDataEncryptionKey` from `CryptoVault`. HPKE will replace them later.
