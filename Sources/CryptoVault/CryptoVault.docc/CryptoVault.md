# ``CryptoVault``

AES-256-GCM encryption, Ed25519, ECDSA P-256 and RSA signing, RSA key wrapping, X25519 and P-256 key agreement and Secure Enclave key wrapping for iOS and macOS, built on CryptoKit.

## Overview

CryptoVault splits the work in two. The library owns the flow: key size, nonce, strict checks, key storage and one uniform error. Your app owns the contract: labels, key IDs, payload layouts, size limits and replay rules. Each app can choose its own contract, and the flow stays the same.

The library encrypts and signs the bytes you give it, unchanged. The example app (`Example/example/AES/AESContract.swift`) shows one way to build a contract.

## Topics

### Encryption

- ``AESGCMCipher``

### Key protection

- ``CryptoVaultP256``
- ``CryptoVaultP256Configuration``
- ``CryptoVaultP256Info``
- ``UserAuthentication``
- ``P256Encryptor``
- ``SecureEnclaveKeyStore``
- ``SecureEnclaveKeyStoreConfiguration``
- ``SecureDataStore``
- ``KeychainDataStore``
- ``DataAccessibility``

### RSA

- ``RSAKeyWrapper``
- ``RSAUnwrappingKey``
- ``RSASigner``
- ``RSAVerifier``
- ``RSAKeyConfiguration``
- ``RSAModulusPolicy``
- ``RSAPublicKeyEncoding``
- ``RSAKeyInfo``

### Key agreement

- ``X25519KeyPair``
- ``X25519KeyAgreement``
- ``P256KeyPair``
- ``P256AgreementKey``
- ``P256KeyAgreement``
- ``P256AgreementConfiguration``
- ``P256PublicKeyEncoding``
- ``P256AgreementKeyInfo``

### Signing

- ``Ed25519Signer``
- ``Ed25519Verifier``
- ``Ed25519Configuration``
- ``Ed25519KeyInfo``
- ``ECDSASigner``
- ``ECDSAVerifier``
- ``ECDSAConfiguration``
- ``ECDSAFormat``
- ``ECDSAPublicKeyEncoding``
- ``ECDSASignatureEncoding``
- ``ECDSATwinPolicy``
- ``ECDSAKeyInfo``
- ``KeyProtection``

### Errors

- ``CryptoVaultError``
