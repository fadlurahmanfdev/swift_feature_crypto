# Changelog

## Unreleased

### Added
- Swift Package (`Package.swift`, iOS 16 / macOS 13) with a test target.
- `AESGCMCipher`: AES-256-GCM encrypt and decrypt with a versioned payload format (`version | keyID | nonce | ciphertext | tag`).
- `CryptoVaultError` (`invalidKey`, `decryptionFailed`).
- `Vectors/aes-gcm-v1.json`: shared test vectors (NIST primitive vectors, payload vectors, negative vectors).
- Example app feature: AES-GCM round trip.

### Removed
- The old ECDH hybrid `encrypt` / `decrypt` and `generateDataEncryptionKey` from `CryptoVault`. HPKE will replace them later.
