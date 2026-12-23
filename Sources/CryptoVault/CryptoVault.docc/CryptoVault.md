# ``CryptoVault``

AES-256-GCM and HPKE encryption, RSA-OAEP, Ed25519, ECDSA P-256 and RSA-PSS signatures, X25519 and P-256 key agreement, Secure Enclave keys and Keychain storage for iOS and macOS.

## Overview

CryptoVault splits the work in two. The library owns the flow: key size, nonce, strict checks and errors that give no detail about untrusted input. Your app owns the contract: labels, key IDs, payload layouts, size limits and replay rules. Each app can choose its own contract, and the flow stays the same.

The library encrypts and signs the bytes you give it, unchanged. The example app (`Example/example/AES/AESContract.swift`) shows one way to build a contract.

## Topics

### Encryption

- ``CryptoVaultAES``
- ``CryptoVaultHPKE``
- ``CryptoVaultRSAOaep``
- ``CryptoVaultRSAPublicKeyEncoding``

### Signing

- ``CryptoVaultEd25519``
- ``CryptoVaultECDSA``
- ``CryptoVaultRSAPSS``

### Key agreement

- ``CryptoVaultX25519``
- ``CryptoVaultECDH``

### Key protection and storage

- ``CryptoVaultECIES``
- ``CryptoVaultKeychainManager``
- ``CryptoVaultSEKeyManager``
- ``CryptoVaultSecureEnclaveConfiguration``
- ``CryptoVaultUserAuthentication``

### Types for later use

No public call takes or returns these types yet.

- ``CryptoVaultECIESInfo``
- ``CryptoVaultKeyProtection``
- ``CryptoVaultRSAModulusPolicy``

### Errors

- ``CryptoVaultError``
