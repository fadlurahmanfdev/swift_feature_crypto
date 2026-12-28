# Changelog

## 0.2.0

### Added

- `CryptoVaultECDSA.sign`, `CryptoVaultECIES.decrypt` and `CryptoVaultECDH.sharedSecret` with a tag also take an optional `LAContext`, for your own prompt texts. The calls without it are unchanged.

### Changed

- A prompt canceled by the app or an invalidated `LAContext` throws `userAuthenticationFailed`.

## 0.1.0

### Changed

- The minimum is iOS 13, down from iOS 16. `deriveKey` on `CryptoVaultX25519` and `CryptoVaultECDH` needs iOS 14.

## 0.0.1

First release. A Swift package for iOS 16+ and macOS 13+, built on CryptoKit and the Security framework.

### Added

- `CryptoVaultAES`: AES-256-GCM encryption with your own `aad`.
- `CryptoVaultHPKE`: HPKE with X25519, HKDF-SHA256 and AES-256-GCM (iOS 17 or macOS 14).
- `CryptoVaultRSAOaep`: RSA-OAEP encryption with SHA-256.
- `CryptoVaultRSAPSS`: RSA-PSS signatures with SHA-256.
- `CryptoVaultRSAPublicKeyEncoding`: RSA public keys as PKCS#1 (default) or SPKI DER.
- `CryptoVaultEd25519`: Ed25519 signatures with strict verification.
- `CryptoVaultECDSA`: ECDSA P-256 signatures with a Secure Enclave key or a software key.
- `CryptoVaultX25519`: X25519 key agreement and HKDF-SHA256 key derivation.
- `CryptoVaultECDH`: P-256 key agreement with a Secure Enclave key or a software key.
- `CryptoVaultECIES`: encryption of a secret to a P-256 key, in the Secure Enclave or in software.
- `CryptoVaultKeychainManager`: bytes in the Keychain, one item per service and account.
- `CryptoVaultSEKeyManager`: Secure Enclave availability, key lookup and key deletion.
- `CryptoVaultSecureEnclaveConfiguration`: optional Face ID, Touch ID or passcode for new Secure Enclave keys.
- `CryptoVaultError`.
- An example app and shared test vectors.

### Key rules

- RSA keys, public and private, must be 2048 to 4096 bits with the exponent 65537.

### Known limits

- The Secure Enclave and Keychain paths are not covered by automated tests.
- RSA private keys are read and written as PKCS#1 DER only.
