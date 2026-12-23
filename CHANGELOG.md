# Changelog

## 0.0.1

### Removed
- The old `CryptoVaultKeychainManager` (it took a service name and an accessibility level), `CryptoVaultSecureDataStore` and `CryptoVaultDataAccessibility`. The new `CryptoVaultKeychainManager` takes only an optional service: items stay on this device and are readable while it is unlocked.
- The old `CryptoVaultX25519` class and `CryptoVaultX25519Agreement`. `CryptoVaultX25519` is now a struct that keeps no key: `generateKeyPair`, `sharedSecret` and a static `deriveKey`.
- The old `CryptoVaultECDH`, `CryptoVaultECDHAgreement`, `CryptoVaultECDHConfiguration`, `CryptoVaultECDHKeyInfo` and `CryptoVaultECDHPublicKeyEncoding`, with their internal key stores. `CryptoVaultECDH` is now the type described under Added.
- `CryptoVaultRSAV2` is split into `CryptoVaultRSAOaep` (encrypt, decrypt) and `CryptoVaultRSAPSS` (sign, verify). The key bytes and algorithms are the same.
- The old `CryptoVaultECDSA` with its configuration, format and key info types, and its tests. `CryptoVaultECDSA` is now the type described under Added. Keys made by the old type cannot be used by the new one.

### Added
- `CryptoVaultKeychainManager(service:)`: items are kept per service and account, with the default service `com.fadlurahmanfdev.cryptovault`.
- `CryptoVaultSEKeyManager.deleteSecureEnclaveKey(tag:)`.
- `CryptoVaultError.keyLocked` for a locked device. `CryptoVaultECIES.decrypt(_:tag:)` now throws `decryptionFailed` when the key exists and the bytes do not open, and `keyUnavailable` only when no key has the tag.
- `CryptoVaultSecureEnclaveConfiguration`: an optional setting on `CryptoVaultECIES`, `CryptoVaultECDSA` and `CryptoVaultECDH` for the user authentication level of new Secure Enclave keys (default `.none`). Signing and agreement now report a cancelled or failed prompt as `userAuthenticationFailed`.
- `CryptoVaultECDH`: ECDH P-256 with a Secure Enclave key named by a tag (`generateSecureEnclaveKey`, `sharedSecret`) a key pair in memory (`generateKeyPair`), agreement with either kind of key (`sharedSecret`) and a static HKDF-SHA256 `deriveKey` that returns a 32-byte AES key. The ECDH example app demo now uses it and replaces the earlier ECDH demos.
- Renamed `CryptoVaultP256V2` to `CryptoVaultECIES` and `CryptoVaultP256Info` to `CryptoVaultECIESInfo`. The behavior and the Keychain tags are the same.
- `CryptoVaultECIES`: `generateKey(tag:)` is now `generateSecureEnclaveKey(tag:)`. Added `generateKeyPair`, `decrypt(_:privateKey:)` and the static `encrypt(_:publicKey:)` for software keys, with an example app demo for each kind of key.
- Renamed `CryptoVaultKeychainDataStore` to `CryptoVaultKeychainManager`. The behavior and the Keychain items are the same.
- `CryptoVaultSEKeyManager`: `isSecureEnclaveAvailable()` and `containsKey(tag:)`.
- `CryptoVaultECDSA`: ECDSA P-256 with SHA-256 with a Secure Enclave key named by a tag (`generateSecureEnclaveKey`, `publicKey`, `sign`) or a software key pair in memory (`generateKeyPair`, `sign`), and a static `verify` (DER signature, 65-byte public key). The ECDSA example app demos, one per kind of key, use it and replaces the earlier ECDSA demos.
- `Vectors/ecdh-p256-v1.json` (the RFC 5903 256-bit group, keys derived with OpenSSL and checked from both sides, rejected peer keys) and its tests.
- Example app: the feature screen lists the algorithms (AES-GCM, RSA, Ed25519, ECDSA P-256, ECDH and HKDF, HPKE), and each algorithm lists its demos. Every algorithm has a software demo where all keys are variables, and, except HPKE, a Secure Enclave demo where the mobile client key is protected by an enclave P-256 key and the server key stays a variable. The RSA demos sign a login that the server verifies and wrap an AES key both ways. The ECDH enclave demo uses `CryptoVaultECDH` on the client.
- `CryptoVaultRSA`: RSA for either party in one class. `wrap` (static) takes a 256-bit key and a public key and returns as many bytes as the modulus, with OAEP, SHA-256, MGF1 with SHA-256 and an empty label. `unwrap` opens it with the unwrapping key of the service. A wrong length, bad padding, a wrong unwrapped length and a changed byte all throw `CryptoVaultError.decryptionFailed`. `sign` signs the caller's bytes unchanged with PSS, SHA-256, MGF1 with SHA-256 and a 32-byte salt, and checks each signature before returning it. `verify` (static) checks the key, the signature length and the signature, and throws `CryptoVaultError.verificationFailed` for every failure. There is no PKCS#1 v1.5 path. The signing key and the unwrapping key live in separate slots with their own calls (`generateSigningKey`, `signingKeyInfo`, `deleteSigningKey`, `generateUnwrappingKey`, `unwrappingKeyInfo`, `deleteUnwrappingKey`), so one RSA key never does both jobs.
- `CryptoVaultRSAConfiguration`, `CryptoVaultRSAModulusPolicy`, `CryptoVaultRSAPublicKeyEncoding` and `CryptoVaultRSAKeyInfo`. The service, `requireHardware`, the user authentication level, the modulus policy and the public key encoding are required parameters with no default. The key tries 3072 bits first, falls back to 2048 only under `allow2048Fallback`, and reports the real size and protection level.
- RSA public keys are read with a strict DER reader (PKCS#1 or SubjectPublicKeyInfo): minimal lengths, an odd modulus of 2048 to 4096 bits, exponent 65537, no trailing bytes.
- The Secure Enclave cannot hold an RSA key, so the private key is wrapped by a P-256 key and only the wrapped bytes are stored (`CryptoVaultKeyProtection.hardwareWrapped`, or `.software` where there is no Secure Enclave). The wrapping key tags `<service>.rsa-signing.wrap` and `<service>.rsa-unwrapping.wrap` are fixed.
- `Vectors/rsa-v1.json`: keys, OAEP ciphertexts and PSS signatures made with OpenSSL, rejected OAEP and PSS cases, and out-of-policy public keys, with their tests. They confirm the parameters Apple does not document: the OAEP constant uses MGF1 with SHA-256, and the PSS constant signs and verifies with a 32-byte salt.
- Example app features "RSA: wrap a key", "RSA: key wrap, rejected cases", "RSA: sign and verify" and "RSA: rejected signatures", with a log line for each step. `Example/example/RSAContract.swift` holds the app's contract. The RSA flows run off the main thread.
- `CryptoVaultECIES`, `CryptoVaultECIESConfiguration`, `CryptoVaultECIESInfo` and `CryptoVaultUserAuthentication`: one P-256 key per service, created inside the Secure Enclave (a non-extractable software key where there is none), with `encrypt`, `decrypt`, `keyInfo` and `deleteKey` on plain `Data`. The Secure Enclave holds P-256 keys only, so an AES key, an Ed25519 seed or an RSA key is protected by encrypting it to this key. `requireHardware` and the user authentication level are required parameters with no default, and a level other than `.none` needs the Secure Enclave.
- `CryptoVaultECIES.encrypt(_:publicKey:)`: any party that holds a P-256 public key can encrypt a secret to it (ECIES on P-256, X9.63 key derivation with SHA-256, AES-GCM). It checks the public key and throws `CryptoVaultError.wrappingFailed` for every failure. The wrapped form is `ephemeral public key (65) | ciphertext | tag (16)`.
- `CryptoVaultError.wrappingFailed` and `CryptoVaultError.userAuthenticationFailed`. A cancelled or failed user prompt is no longer reported as a lost key.
- `Vectors/key-wrapping-v1.json`: blobs encrypted outside the package with CryptoKit primitives from the documented ECIES construction, and their tests. Unwrapping them confirms the algorithm and the layout.
- `AGENTS.md`: layers, SOLID rules, and rules for hardware and software keys.
- `CryptoVaultECDSA`: ECDSA P-256 with SHA-256 for either party. It creates the key inside the Secure Enclave and keeps only an opaque blob in the Keychain. Where there is no Secure Enclave it uses a software key wrapped by a non-extractable key. It signs the caller's bytes unchanged, hashes them once, takes no nonce, and checks each signature before returning it. The static `verify` checks the signature length or strict DER, `r` and `s` in `[1, n-1]`, the twin policy and the public key (on the curve, not the point at infinity, not another curve), and throws `CryptoVaultError.verificationFailed` for every failure.
- `CryptoVaultECDSAConfiguration` and `CryptoVaultECDSAFormat`: the public key encoding (`x963` or `subjectPublicKeyInfo`), the signature encoding (`raw` or `der`), the twin policy (`acceptBoth` or `requireLowS`), the service name, `requireHardware` and the size limit are required parameters with no default, because they are the app's contract.
- `CryptoVaultKeyProtection.hardware`: the key was created inside the Secure Enclave and never leaves it.
- `Vectors/ecdsa-p256-v1.json`: RFC 6979 answers, Project Wycheproof signature and public key cases, and OpenSSL keys and signatures with their twins, and its tests.
- `CryptoVaultEd25519.verify(_:for:publicKey:)`: any party can check an Ed25519 signature with the same strict profile `sign` uses on its own signatures. It throws the new `CryptoVaultError.verificationFailed` for every failure. `Vectors/ed25519-v1.json` now also drives the public verifier tests.
- `AGENTS.md` explains the split with an example (the sealed form belongs to the library, a payload with a version and a key ID belongs to the app) and adds the rule that every scheme exposes both halves to any party.
- Example app: four features with logs of the important steps (AES happy flow, AES with a wrong key, Ed25519 sign and verify, X25519 agreement with an ephemeral and a one-time key pair).
- `Vectors/ecdh-hkdf-v1.json` (RFC 7748 and RFC 5869 answers, keys derived with OpenSSL and checked from both sides, rejected peer keys) and its tests.
- Example app feature "X25519 key agreement". `Example/example/ECDHContract.swift` holds the app's contract (label, salt, `info` and `aad` layouts, purposes, payload, challenge lifetime, message limit). `ECDHDemo.swift` runs the sender and the server role with the library.
- `AGENTS.md` and `CLAUDE.md`: the rule for what belongs to the library and what belongs to the app.
- `CryptoVaultEd25519` (`generateKey`, `keyInfo`, `sign`, `deleteKey`; `sign` returns the raw 64-byte signature) and the strict verification profile (S below the group order, no small-order or non-canonical points). The seed is wrapped by a Secure Enclave key (software wrapping key where there is none) and never stored in the clear.
- `Vectors/ed25519-v1.json`, generated with OpenSSL.
- Swift Package (`Package.swift`, iOS 16 / macOS 13) with a test target.
- `CryptoVaultAES`: AES-256-GCM encrypt and decrypt of `nonce | ciphertext | tag` with caller-supplied `aad`. No label, key ID or version is added: the contract belongs to the app.
- `CryptoVaultError`.
- `Vectors/aes-gcm-v1.json`: shared test vectors (NIST primitive vectors, sealed vectors, negative vectors).
- Example app features: AES-GCM round trip and Ed25519 signing. `Example/example/AppContract.swift` shows an app-owned contract (service name, key ID, size limit, freshness window, signed-message layout, label, payload envelope).

### Changed
- Breaking: every public type has the prefix `CryptoVault`, and each algorithm has one class that holds all its roles. The old names are gone, with no deprecated aliases. Internal types keep their names. Method names, error cases, wire formats and Keychain tags are unchanged.

  | Before | After |
  |--------|-------|
  | `AESGCMCipher` | `CryptoVaultAES` |
  | `Ed25519Signer`, `Ed25519Verifier` | `CryptoVaultEd25519` (`verify` is static) |
  | `Ed25519Configuration`, `Ed25519KeyInfo` | `CryptoVaultEd25519Configuration`, `CryptoVaultEd25519KeyInfo` |
  | `ECDSASigner`, `ECDSAVerifier` | `CryptoVaultECDSA` (`verify` is static) |
  | `ECDSAConfiguration`, `ECDSAFormat`, `ECDSAKeyInfo`, `ECDSAPublicKeyEncoding`, `ECDSASignatureEncoding`, `ECDSATwinPolicy` | the same names with `CryptoVault` in front |
  | `RSASigner`, `RSAVerifier`, `RSAKeyWrapper`, `RSAUnwrappingKey` | `CryptoVaultRSA` (`verify` and `wrap` are static; `generateKey`, `keyInfo` and `deleteKey` are now `generateSigningKey`, `signingKeyInfo`, `deleteSigningKey` and the `Unwrapping` forms) |
  | `RSAKeyConfiguration` | `CryptoVaultRSAConfiguration` |
  | `RSAKeyInfo`, `RSAPublicKeyEncoding`, `RSAModulusPolicy` | `CryptoVaultRSAKeyInfo`, `CryptoVaultRSAPublicKeyEncoding`, `CryptoVaultRSAModulusPolicy` |
  | `P256AgreementKey` | `CryptoVaultECDH` |
  | `P256KeyPair` | removed: create a `CryptoVaultECDH` and call `deleteKey` after the exchange |
  | `P256AgreementConfiguration`, `P256AgreementKeyInfo`, `P256KeyAgreement`, `P256PublicKeyEncoding` | `CryptoVaultECDHConfiguration`, `CryptoVaultECDHKeyInfo`, `CryptoVaultECDHAgreement`, `CryptoVaultECDHPublicKeyEncoding` |
  | `X25519KeyPair`, `X25519KeyAgreement` | `CryptoVaultX25519`, `CryptoVaultX25519Agreement` |
  | `HPKECipher`, `HPKEKeyPair` | `CryptoVaultHPKE` (`seal` is static) |
  | `P256Encryptor` | `CryptoVaultECIES.encrypt(_:publicKey:)` (static) |
  | `SecureEnclaveKeyStore`, `SecureEnclaveKeyStoreConfiguration` | `CryptoVaultSecureEnclaveKeyStore`, `CryptoVaultSecureEnclaveKeyStoreConfiguration` |
  | `KeychainDataStore`, `SecureDataStore` | `CryptoVaultKeychainManager`, `CryptoVaultSecureDataStore` |
  | `KeyProtection`, `UserAuthentication`, `DataAccessibility` | `CryptoVaultKeyProtection`, `CryptoVaultUserAuthentication`, `CryptoVaultDataAccessibility` |
- `AGENTS.md`, `README.md` and the DocC page follow the one-class-per-algorithm rule.
- `WrappingKey`, `WrappingKeyConfiguration`, `WrappingKeyInfo` and `KeyWrapper` are now `CryptoVaultECIES`, `CryptoVaultECIESConfiguration`, `CryptoVaultECIESInfo` and the static `CryptoVaultECIES.encrypt(_:publicKey:)`. `wrap` and `unwrap` are `encrypt` and `decrypt`, and the `SymmetricKey` overloads are gone: pass the key bytes. The Keychain tag `<service>.wrapping-key.wrap` is unchanged, so installed keys keep working.
- Example app: the AES demos call `CryptoVaultAES` directly. `DemoEnvelope`, `WrappedKeyContract` and `WrappedKeyDemo` are removed, and the AES demos log every step and three rejected cases.
- The example app is grouped the same way: a folder per scheme (`AES`, `Ed25519`, `ECDSA`, `ECDH`, `HPKE`, `RSA`, `KeyCustody`) with its contract and demo, `Shared` for `DemoLog`, `DemoEnvelope` and `SignedMessage`, and `App` for the screens. `AppContract` is split into `AESContract` and `Ed25519Contract`, `Demos` into `AESDemo` and `Ed25519Demo`, and the signed message layout that Ed25519, ECDSA and RSA used three times is one `SignedMessage.build`. Demo output and bytes are the same.
- Source and test files moved into a folder per scheme (`AES`, `Ed25519`, `ECDSA`, `ECDH`, `HPKE`, `RSA`, `KeyCustody`) inside `API/`, `Configuration/`, `Model/` and `Tests/CryptoVaultTests/API/`. No type, name or behavior changed. The key wrapping and storage types (`CryptoVaultECIES`, `CryptoVaultSecureDataStore`, `CryptoVaultKeychainManager`) are in `KeyCustody`.
- `KeychainSeedVault` and `KeychainECDSAKeyStore` create, wrap, unwrap and delete their wrapping key through the new internal `WrappingKeyVault`, and `KeychainRecordStore` stores through `CryptoVaultKeychainManager`. The hardware or software choice exists once. Keychain tags and the stored record layout are unchanged, so existing keys keep working.
- `StoredKeyRecord` takes the public key length as a parameter (32 for Ed25519, 65 for ECDSA) and calls its key bytes `keyData`. The stored Ed25519 layout is unchanged. The Keychain item code moved to `KeychainRecordStore`, shared by the Ed25519 and ECDSA vaults.
- The doc comments of `CryptoVaultKeyProtection` and `CryptoVaultError` cover both signing schemes.
- Doc comments of `CryptoVaultEd25519`, `CryptoVaultEd25519KeyInfo` and `CryptoVaultKeyProtection` no longer name a sender, a recipient or a server. The `CryptoVaultX25519` doc says a pair lives in memory only.
- `CryptoVaultEd25519` no longer takes a key ID. `generateKey()`, `keyInfo()`, `sign(_:)` and `deleteKey()` act on the one key named by `CryptoVaultEd25519Configuration.service`, and `CryptoVaultEd25519KeyInfo` has no `keyID`. CryptoKit does not need a key ID, and its width and format are the app's contract. To keep several keys, create a signer per service.
- The message size limit is now `CryptoVaultEd25519Configuration.maximumMessageByteCount` (default 1 MiB, minimum 1). `CryptoVaultEd25519.maximumMessageByteCount` is gone.
- Documentation and the DocC overview now describe each method in two parts: what the library does (the flow) and what the app decides (the contract).
- Sources moved to `Sources/CryptoVault` with `API`, `Model`, `Exception`, `Configuration` and `Internal` folders. The example app is now `Example/`.

### Removed
- The rejected-case demos of the example app (AES wrong key, AES key rejected cases, ECDSA, RSA wrap and RSA signature rejected cases, HPKE replay) and the flat feature list. The failure cases stay in the unit tests. `Ed25519Contract` no longer has `LoginSignedMessage`, and `ECDSAContract` no longer has the strict format and the twin forms.
- The `CryptoVault` class (Secure Enclave key agreement and Keychain helpers), `KeyError`, and the old Xcode framework project.
- The old ECDH hybrid `encrypt` / `decrypt` and `generateDataEncryptionKey` from `CryptoVault`. HPKE will replace them later.
