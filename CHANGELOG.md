# Changelog

## Unreleased

### Added
- `Ed25519Signer`, `SignedMessage` and the strict verification profile (S below the group order, no small-order or non-canonical points). The seed is wrapped by a Secure Enclave key (software wrapping key where there is none) and never stored in the clear.
- `Vectors/ed25519-v1.json`, generated with OpenSSL.
- Swift Package (`Package.swift`, iOS 16 / macOS 13) with a test target.
- `AESGCMCipher`: AES-256-GCM encrypt and decrypt with a versioned payload format (`version | keyID | nonce | ciphertext | tag`).
- `CryptoVaultError` (`invalidKey`, `decryptionFailed`).
- `Vectors/aes-gcm-v1.json`: shared test vectors (NIST primitive vectors, payload vectors, negative vectors).
- Example app feature: AES-GCM round trip.

### Changed
- Sources moved to `Sources/CryptoVault` with `API`, `Model`, `Exception`, `Configuration` and `Internal` folders. The example app is now `Example/`.

### Removed
- The `CryptoVault` class (Secure Enclave key agreement and Keychain helpers), `KeyError`, and the old Xcode framework project.
- The old ECDH hybrid `encrypt` / `decrypt` and `generateDataEncryptionKey` from `CryptoVault`. HPKE will replace them later.
