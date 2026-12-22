# ``CryptoVault``

AES-256-GCM encryption, Ed25519, ECDSA P-256 and RSA signing, RSA key wrapping, X25519 and P-256 key agreement and Secure Enclave key wrapping for iOS and macOS, built on CryptoKit.

## Overview

CryptoVault splits the work in two. The library owns the flow: key size, nonce, strict checks, key storage and one uniform error. Your app owns the contract: labels, key IDs, payload layouts, size limits and replay rules. Each app can choose its own contract, and the flow stays the same.

The library encrypts and signs the bytes you give it, unchanged. The example app (`Example/example/AES/AESContract.swift`) shows one way to build a contract.

## Topics

### Encryption

- ``CryptoVaultAES``
- ``CryptoVaultHPKE``

### Key protection

- ``CryptoVaultECIES``
- ``CryptoVaultECIESConfiguration``
- ``CryptoVaultECIESInfo``
- ``CryptoVaultUserAuthentication``
- ``CryptoVaultKeyProtection``
- ``CryptoVaultSecureEnclaveKeyStore``
- ``CryptoVaultSecureEnclaveKeyStoreConfiguration``
- ``CryptoVaultSecureDataStore``
- ``CryptoVaultKeychainDataStore``
- ``CryptoVaultDataAccessibility``

### RSA

- ``CryptoVaultRSA``
- ``CryptoVaultRSAConfiguration``
- ``CryptoVaultRSAModulusPolicy``
- ``CryptoVaultRSAPublicKeyEncoding``
- ``CryptoVaultRSAKeyInfo``

### Key agreement

- ``CryptoVaultX25519``
- ``CryptoVaultX25519Agreement``
- ``CryptoVaultECDH``
- ``CryptoVaultECDHAgreement``
- ``CryptoVaultECDHConfiguration``
- ``CryptoVaultECDHPublicKeyEncoding``
- ``CryptoVaultECDHKeyInfo``

### Signing

- ``CryptoVaultEd25519``
- ``CryptoVaultEd25519Configuration``
- ``CryptoVaultEd25519KeyInfo``
- ``CryptoVaultECDSA``
- ``CryptoVaultECDSAV2``
- ``CryptoVaultECDSAConfiguration``
- ``CryptoVaultECDSAFormat``
- ``CryptoVaultECDSAPublicKeyEncoding``
- ``CryptoVaultECDSASignatureEncoding``
- ``CryptoVaultECDSATwinPolicy``
- ``CryptoVaultECDSAKeyInfo``

### Errors

- ``CryptoVaultError``
