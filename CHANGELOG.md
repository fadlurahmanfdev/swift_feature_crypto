# Changelog

## Unreleased

### Added
- `WrappingKey`, `WrappingKeyConfiguration`, `WrappingKeyInfo` and `UserAuthentication`: one P-256 wrapping key per service, created inside the Secure Enclave (a non-extractable software key where there is none), with `wrap`, `unwrap`, `keyInfo` and `deleteKey`. The Secure Enclave holds P-256 keys only, so an AES key, an Ed25519 seed or an RSA key is protected by wrapping it with this key. `SymmetricKey` overloads wrap and unwrap an AES key without a `Data` copy in the caller's code. `requireHardware` and the user authentication level are required parameters with no default, and a level other than `.none` needs the Secure Enclave.
- `KeyWrapper.wrap(_:publicKey:)`: any party that holds a P-256 public key can wrap a secret to it (ECIES on P-256, X9.63 key derivation with SHA-256, AES-GCM). It checks the public key and throws `CryptoVaultError.wrappingFailed` for every failure. The wrapped form is `ephemeral public key (65) | ciphertext | tag (16)`.
- `SecureDataStore` and `KeychainDataStore`: save, load and delete opaque bytes under an account, this device only and never synced, with no overwrite. `DataAccessibility` (`whenUnlockedThisDeviceOnly`, `afterFirstUnlockThisDeviceOnly`) is a required parameter with no default. The library does not chain generate, wrap and save: the flow is the app's.
- `CryptoVaultError.wrappingFailed` and `CryptoVaultError.userAuthenticationFailed`. A cancelled or failed user prompt is no longer reported as a lost key.
- `Vectors/key-wrapping-v1.json`: blobs wrapped outside the package with CryptoKit primitives from the documented ECIES construction, and their tests. Unwrapping them confirms the algorithm and the layout.
- Example app features "AES key in the Secure Enclave" and "AES key: rejected cases", with a log line for each step. `Example/example/WrappedKeyContract.swift` holds the app's flow (`AESKeyVaultFlow`), the stored layout, the account names and the policy.
- `AGENTS.md`: layers, SOLID rules, and rules for hardware and software keys.
- `ECDSASigner` and `ECDSAVerifier`: ECDSA P-256 with SHA-256 for either party. The signer creates the key inside the Secure Enclave and keeps only an opaque blob in the Keychain. Where there is no Secure Enclave it uses a software key wrapped by a non-extractable key. It signs the caller's bytes unchanged, hashes them once, takes no nonce, and checks each signature before returning it. The verifier checks the signature length or strict DER, `r` and `s` in `[1, n-1]`, the twin policy and the public key (on the curve, not the point at infinity, not another curve), and throws `CryptoVaultError.verificationFailed` for every failure.
- `ECDSAConfiguration` and `ECDSAFormat`: the public key encoding (`x963` or `subjectPublicKeyInfo`), the signature encoding (`raw` or `der`), the twin policy (`acceptBoth` or `requireLowS`), the service name, `requireHardware` and the size limit are required parameters with no default, because they are the app's contract.
- `KeyProtection.hardware`: the key was created inside the Secure Enclave and never leaves it.
- `Vectors/ecdsa-p256-v1.json`: RFC 6979 answers, Project Wycheproof signature and public key cases, and OpenSSL keys and signatures with their twins, and its tests.
- Example app features "ECDSA P-256: sign and verify" (enrollment with proof of possession, login, a second signature, a role swap) and "ECDSA P-256: rejected signatures" (changed byte, another key, wrong length, wrong encoding, the twin under both policies, wrong label, replayed challenge), each with a log line per step. `Example/example/ECDSAContract.swift` holds the app's contract.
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
- `KeychainSeedVault` and `KeychainECDSAKeyStore` create, wrap, unwrap and delete their wrapping key through the new internal `WrappingKeyVault`, and `KeychainRecordStore` stores through `KeychainDataStore`. The hardware or software choice exists once. Keychain tags and the stored record layout are unchanged, so existing keys keep working.
- `StoredKeyRecord` takes the public key length as a parameter (32 for Ed25519, 65 for ECDSA) and calls its key bytes `keyData`. The stored Ed25519 layout is unchanged. The Keychain item code moved to `KeychainRecordStore`, shared by the Ed25519 and ECDSA vaults.
- The doc comments of `KeyProtection` and `CryptoVaultError` cover both signing schemes.
- Doc comments of `Ed25519Signer`, `Ed25519KeyInfo` and `KeyProtection` no longer name a sender, a recipient or a server. The `X25519KeyPair` doc says a pair lives in memory only.
- `Ed25519Signer` no longer takes a key ID. `generateKey()`, `keyInfo()`, `sign(_:)` and `deleteKey()` act on the one key named by `Ed25519Configuration.service`, and `Ed25519KeyInfo` has no `keyID`. CryptoKit does not need a key ID, and its width and format are the app's contract. To keep several keys, create a signer per service.
- The message size limit is now `Ed25519Configuration.maximumMessageByteCount` (default 1 MiB, minimum 1). `Ed25519Signer.maximumMessageByteCount` is gone.
- Documentation and the DocC overview now describe each method in two parts: what the library does (the flow) and what the app decides (the contract).
- Sources moved to `Sources/CryptoVault` with `API`, `Model`, `Exception`, `Configuration` and `Internal` folders. The example app is now `Example/`.

### Removed
- The `CryptoVault` class (Secure Enclave key agreement and Keychain helpers), `KeyError`, and the old Xcode framework project.
- The old ECDH hybrid `encrypt` / `decrypt` and `generateDataEncryptionKey` from `CryptoVault`. HPKE will replace them later.
