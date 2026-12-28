# CryptoVault

## 🙏 Support Me

If you find my apps, libraries, or plugins helpful and would like to support their development and maintenance, you can consider buying me a coffee:

- 🌍 [Support me on Ko-fi (Global)](https://ko-fi.com/fadlurahmanfdev)
- 🇮🇩 [Dukung saya di Trakteer (Indonesia)](https://trakteer.id/fadlurahmanfdev/tip)

---

One Swift package for cryptography, so apps do not copy or rewrite crypto code. It builds on Apple CryptoKit and does not implement any cipher itself. RSA uses the Security framework, because CryptoKit has no RSA. More methods will follow.

| Job | Type |
|-----|------|
| AES-256-GCM encryption | [`CryptoVaultAES`](#aes-256-gcm) |
| HPKE encryption to a public key | [`CryptoVaultHPKE`](#hpke) |
| RSA-OAEP encryption | [`CryptoVaultRSAOaep`](#rsa-oaep-encryption) |
| Ed25519 signatures | [`CryptoVaultEd25519`](#ed25519-signatures) |
| ECDSA P-256 signatures | [`CryptoVaultECDSA`](#ecdsa-p-256-signatures) |
| RSA-PSS signatures | [`CryptoVaultRSAPSS`](#rsa-pss-signatures) |
| X25519 key agreement | [`CryptoVaultX25519`](#x25519-key-agreement) |
| P-256 key agreement | [`CryptoVaultECDH`](#p-256-key-agreement) |
| Encrypting a secret to a P-256 key | [`CryptoVaultECIES`](#cryptovaultecies) |
| Keeping bytes in the Keychain | [`CryptoVaultKeychainManager`](#cryptovaultkeychainmanager) |
| Checking for the Secure Enclave and a key | [`CryptoVaultSEKeyManager`](#cryptovaultsekeymanager) |
| Errors | [`CryptoVaultError`](#errors) |

## Install

Swift Package Manager, iOS 13+ and macOS 13+. `deriveKey` (HKDF, for X25519 and ECDH) needs iOS 14. HPKE needs iOS 17 or macOS 14.

```swift
.package(url: "https://github.com/fadlurahmanfdev/swift_feature_crypto.git", from: "0.2.0")
```

Then add the `CryptoVault` product to your target.

## Flow and contract

The library and your app each own one half.

- The flow is the library's. Key size, nonce, strict checks and a uniform error are the same in every app, so the library does them.
- The contract is your app's. Labels, key IDs, message layouts, size limits, freshness windows and replay rules can differ from app to app. The library takes them as parameters and never picks them for you. It signs and encrypts the bytes you give it, unchanged.

The library never makes a secret, encrypts it and saves it in one call. You make the key with its own scheme, encrypt the bytes with [`CryptoVaultECIES`](#cryptovaultecies) and save them with [`CryptoVaultKeychainManager`](#cryptovaultkeychainmanager). Account names, rotation and retries are your app's flow.

Each layer uses only the layers below it.

| Layer | Types | Owns |
|-------|-------|------|
| App | Your code, `Example/example/<Scheme>/*Contract.swift` | Flows, labels, key IDs, account names, rotation, payload layouts, limits, policy |
| Schemes | `CryptoVaultAES`, `CryptoVaultHPKE`, `CryptoVaultEd25519`, `CryptoVaultECDSA`, `CryptoVaultRSAOaep`, `CryptoVaultRSAPSS`, `CryptoVaultX25519`, `CryptoVaultECDH` | The algorithm, strict checks and a uniform error |
| Key custody | `CryptoVaultECIES`, `CryptoVaultKeychainManager`, `CryptoVaultSEKeyManager` | Where key bytes live and how they are protected at rest |

In the examples below, names such as `message`, `aad`, `salt`, `info` and `peerPublicKey` are bytes (`Data`) that your app supplies.

## AES-256-GCM

```swift
import CryptoKit
import CryptoVault

let key = CryptoVaultAES.generateKey()   // 256-bit SymmetricKey

// `aad` is authenticated but not encrypted. You decide what goes in it.
let aad = Data("user-42".utf8)

let sealed = try CryptoVaultAES.encrypt(Data("secret".utf8), using: key, authenticating: aad)
let plain = try CryptoVaultAES.decrypt(sealed, using: key, authenticating: aad)

// No valid sealed value is shorter than this (28 bytes).
let longEnough = sealed.count >= CryptoVaultAES.minimumSealedByteCount
```

`aad` defaults to empty on both calls. The library makes a new random nonce for every message and returns `nonce (12) | ciphertext (n) | tag (16)`, the bytes CryptoKit calls `combined`. `encrypt` throws `invalidKey` if the key is not 256 bits. `decrypt` throws `decryptionFailed` for every failure.

Your app decides the payload around the sealed bytes (a version byte, a key ID), the `aad` bytes, the replay rule and when to rotate the key. [`AESContract.swift`](Example/example/AES/AESContract.swift) shows one app's choices.

## HPKE

Use HPKE to encrypt to a public key without sharing a secret first. The suite is X25519, HKDF-SHA256 and AES-256-GCM. It needs iOS 17 or macOS 14.

```swift
let hpke = CryptoVaultHPKE()
let pair = hpke.generateKeyPair()   // 32 bytes each, in memory only

// Any party that holds the public key can seal.
let sealed = try CryptoVaultHPKE.seal(message, to: pair.publicKey, info: info, aad: aad)

// Only the holder of the private key can open.
let opened = try hpke.open(sealed, privateKey: pair.privateKey, info: info, aad: aad)
```

The sealed form is `enc (32) | ciphertext (n) | tag (16)`. `info` and `aad` must be the same bytes on both sides. `seal` throws `encryptionFailed` and `open` throws `decryptionFailed`, with no detail. HPKE here does not say who sealed the message, so sign it if that matters.

## RSA-OAEP encryption

Use RSA when an existing peer requires it. Prefer HPKE when both sides support it.

```swift
let oaep = CryptoVaultRSAOaep()
let pair = try oaep.generateKeyPair()   // 3072-bit, PKCS#1 DER

// Any party that holds the public key can encrypt, up to 318 bytes.
let encrypted = try CryptoVaultRSAOaep.encrypt(message, publicKey: pair.publicKey)
let decrypted = try oaep.decrypt(encrypted, privateKey: pair.privateKey)

// Get the public key again from a stored private key.
let publicKey = try oaep.publicKey(privateKey: pair.privateKey)
```

Public keys are PKCS#1 DER by default. Java, Android and most servers use SPKI (X.509), so pass the encoding when a key crosses to or from them. Private keys are always PKCS#1.

```swift
let spkiKey = try oaep.publicKey(privateKey: pair.privateKey, encoding: .subjectPublicKeyInfo)
let forPeer = try CryptoVaultRSAOaep.encrypt(message, publicKey: peerPublicKey, encoding: .subjectPublicKeyInfo)
```

`generateKeyPair(encoding:)` and `CryptoVaultRSAPSS.verify(_:for:publicKey:encoding:)` take the same option.

OAEP uses SHA-256, MGF1 with SHA-256 and an empty label. Both RSA types accept keys of 2048 to 4096 bits with the exponent 65537. To encrypt more than 318 bytes, encrypt the data with `CryptoVaultAES` and encrypt the AES key with OAEP. `encrypt` throws `encryptionFailed`, `decrypt` throws `decryptionFailed` and `publicKey(privateKey:)` throws `keyUnavailable`.

## Ed25519 signatures

```swift
let ed25519 = CryptoVaultEd25519()
let pair = ed25519.generateKeyPair()   // raw 32-byte seed and public key

let signature = try ed25519.sign(message, privateKey: pair.privateKey)   // 64 bytes

// Any party that holds the public key can verify.
try CryptoVaultEd25519.verify(signature, for: message, publicKey: pair.publicKey)
```

The type holds no key, so your app keeps the private key. Encrypt it before you save it, as in [Protecting keys](#protecting-keys). `sign` throws `signingFailed` if the private key is not 32 bytes. `verify` checks the lengths, the scalar range and small-order or non-canonical points, and throws `verificationFailed` for every failure.

Your app decides the bytes to sign, the label of each flow, the size limit, the freshness window and the replay rule. It also decides where the verifying party gets the public key. Never take it from the message it protects.

## ECDSA P-256 signatures

Use ECDSA P-256 when the private key must live in the Secure Enclave, or when a peer requires it. Prefer Ed25519 when the key can live in software.

With a key inside the Secure Enclave, found by a tag:

```swift
let ecdsa = CryptoVaultECDSA()
let tag = "com.example.signing"

// Returns the saved public key, or nil if this tag has no key yet.
let publicKey: Data
if let saved = try ecdsa.publicKey(tag: tag) {
    publicKey = saved
} else {
    publicKey = try ecdsa.generateSecureEnclaveKey(tag: tag)
}

let signature = try ecdsa.sign(message, tag: tag)
try CryptoVaultECDSA.verify(signature, for: message, publicKey: publicKey)
```

With a software key pair in memory:

```swift
let ecdsa = CryptoVaultECDSA()
let pair = ecdsa.generateKeyPair()   // private key 32 bytes, public key 65 bytes

let signature = try ecdsa.sign(message, privateKey: pair.privateKey)
try CryptoVaultECDSA.verify(signature, for: message, publicKey: pair.publicKey)
```

The hash is SHA-256, the signature is strict DER and the public key is 65 bytes. `verify` throws `verificationFailed` for every failure. A signature and its twin both verify, so never use signature bytes as a message ID. `generateSecureEnclaveKey` throws `hardwareUnavailable` on a device without a Secure Enclave and does not fall back to software.

[`ECDSAContract.swift`](Example/example/ECDSA/ECDSAContract.swift) puts a label, a message ID and a timestamp into the signed bytes.

## RSA-PSS signatures

Use a separate key pair from the one you use for OAEP.

```swift
let pss = CryptoVaultRSAPSS()
let pair = try pss.generateKeyPair()   // 3072-bit, PKCS#1 DER

let signature = try pss.sign(message, privateKey: pair.privateKey)
try CryptoVaultRSAPSS.verify(signature, for: message, publicKey: pair.publicKey)

// Get the public key again from a stored private key.
let publicKey = try pss.publicKey(privateKey: pair.privateKey)
```

PSS uses SHA-256, MGF1 with SHA-256 and a 32-byte salt. `sign` throws `signingFailed`, `verify` throws `verificationFailed` and `publicKey(privateKey:)` throws `keyUnavailable`.

## X25519 key agreement

Each party creates a key pair and sends the public key to the other. Both then get the same shared secret. The shared secret is not a key, so always derive one with `deriveKey` (HKDF-SHA256, 32 bytes). `deriveKey` needs iOS 14, so an app that targets iOS 13 wraps the call in `if #available(iOS 14.0, *)`.

```swift
let x25519 = CryptoVaultX25519()
let mine = x25519.generateKeyPair()     // raw 32-byte keys
let theirs = x25519.generateKeyPair()   // made by the other party

let secret = try x25519.sharedSecret(privateKey: mine.privateKey, peerPublicKey: theirs.publicKey)
let key = CryptoVaultX25519.deriveKey(sharedSecret: secret, salt: salt, info: info)

let sealed = try CryptoVaultAES.encrypt(message, using: key, authenticating: aad)
```

`sharedSecret` throws `keyAgreementFailed` for every failure, including an all-zero secret.

Key agreement does not prove who the other party is, so your app decides how each public key arrives and how each side is authenticated. It also decides the salt, the `info` layout and how long a pair lives. Use one `info` per purpose. Dropping a key after each exchange gives forward secrecy.

## P-256 key agreement

`CryptoVaultECDH` works like X25519 and can also keep its private key inside the Secure Enclave, found by a tag.

```swift
let ecdh = CryptoVaultECDH()
let tag = "com.example.agreement"

// Once. A second call throws keyAlreadyExists, so keep the returned public key.
let enclavePublicKey = try ecdh.generateSecureEnclaveKey(tag: tag)
let peer = ecdh.generateKeyPair()   // in memory, 32 and 65 bytes

let secret = try ecdh.sharedSecret(tag: tag, peerPublicKey: peer.publicKey)
let peerSecret = try ecdh.sharedSecret(privateKey: peer.privateKey, peerPublicKey: enclavePublicKey)

let key = CryptoVaultECDH.deriveKey(sharedSecret: secret, salt: salt, info: info)
```

`secret` and `peerSecret` are equal. A peer public key that is not a 65-byte uncompressed point on the curve throws `keyAgreementFailed`. A tag with no key throws `keyUnavailable`, and a locked device throws `keyLocked`. Use a tag of its own, never one that signs or encrypts.

## Protecting keys

The Secure Enclave holds P-256 keys only. It cannot hold an AES key, an Ed25519 seed or an RSA key. To keep such a key safe at rest, encrypt it to a P-256 key in the Secure Enclave and save only the encrypted bytes.

| Key | Where it can live |
|-----|-------------------|
| ECDSA P-256 signing key | Inside the Secure Enclave (`CryptoVaultECDSA`) |
| P-256 agreement key | Inside the Secure Enclave (`CryptoVaultECDH`) |
| AES key, Ed25519 seed, RSA private key, any other secret | Encrypted with `CryptoVaultECIES`, saved with `CryptoVaultKeychainManager` |

### CryptoVaultECIES

With a key inside the Secure Enclave:

```swift
let ecies = CryptoVaultECIES()
let store = CryptoVaultKeychainManager()
let tag = "com.example.keys.wrap"

if try ecies.publicKey(tag: tag) == nil {
    _ = try ecies.generateSecureEnclaveKey(tag: tag)
}

// Make the secret with its own scheme, encrypt it, then save the bytes.
let aesKey = CryptoVaultAES.generateKey()
let encrypted = try ecies.encrypt(aesKey.withUnsafeBytes { Data($0) }, tag: tag)
try store.save(encrypted, account: "aes.key.1")

// Later. Decryption runs inside the Secure Enclave.
if let saved = try store.load(account: "aes.key.1") {
    let restored = SymmetricKey(data: try ecies.decrypt(saved, tag: tag))
}
```

With a software key pair, or with another party's public key:

```swift
let ecies = CryptoVaultECIES()
let pair = ecies.generateKeyPair()   // private key 32 bytes, public key 65 bytes

// Any party that holds the public key can encrypt.
let encrypted = try CryptoVaultECIES.encrypt(message, publicKey: pair.publicKey)
let decrypted = try ecies.decrypt(encrypted, privateKey: pair.privateKey)
```

The algorithm is ECIES on P-256 with X9.63 SHA-256 and AES-GCM. The encrypted form is `public key (65) | ciphertext (n) | tag (16)`, so a 32-byte AES key becomes 113 bytes.

`encrypt(_:tag:)` needs no user and no Secure Enclave access, and throws `keyUnavailable` for a tag with no key. `decrypt(_:tag:)` throws `keyUnavailable` for a tag with no key, `keyLocked` while the device is locked, `userAuthenticationFailed` when a user prompt was cancelled and `decryptionFailed` when the bytes do not open. The static `encrypt` throws `wrappingFailed` and `decrypt(_:privateKey:)` throws `decryptionFailed`.

[`AESDemo.swift`](Example/example/AES/AESDemo.swift) runs the Secure Enclave flow with a log line for each step.

### Face ID, Touch ID and passcode

Set a configuration to make a Secure Enclave key ask for the user. It works the same on `CryptoVaultECIES`, `CryptoVaultECDSA` and `CryptoVaultECDH`. With no configuration the key asks for nothing.

```swift
let ecdsa = CryptoVaultECDSA(configuration: .init(userAuthentication: .userPresence))
let publicKey = try ecdsa.generateSecureEnclaveKey(tag: "com.example.signing")
```

`.userPresence` accepts biometrics or the passcode. `.biometryCurrentSet` accepts only the biometrics enrolled at creation, and the key is lost when they change. The level is fixed when the key is created. Using the key throws `userAuthenticationFailed` when the user cancels or fails the prompt. Face ID needs `NSFaceIDUsageDescription` in your Info.plist.

To set your own prompt texts, pass an `LAContext` to `CryptoVaultECDSA.sign`, `CryptoVaultECIES.decrypt` or `CryptoVaultECDH.sharedSecret`.

```swift
import LocalAuthentication

let context = LAContext()
context.localizedReason = "Confirm your payment"
context.localizedCancelTitle = "Not now"

let signature = try ecdsa.sign(message, tag: tag, context: context)
let secret = try ecies.decrypt(encrypted, tag: wrapTag, context: context)
let shared = try ecdh.sharedSecret(tag: agreementTag, peerPublicKey: peerPublicKey, context: context)
```

iOS decides which texts it shows. It depends on the biometry and the level, so check your prompt on a real device.

A context that already passed can skip the next prompt, so one approval can cover several calls. Use a new context for each call when each one needs its own approval. A context you cancel or invalidate throws `userAuthenticationFailed`. A context with `interactionNotAllowed` set cannot show a prompt, so a key that needs one throws instead.

### CryptoVaultKeychainManager

It stores plain bytes, one item per service and account, so encrypt a secret before you save it. The service says who owns the item and the account says which item it is. A manager never reads or deletes an item of another service, such as one saved by another library in your app. The default service is `com.fadlurahmanfdev.cryptovault`. Keep the same service between releases, or saved items are no longer found.

```swift
let store = CryptoVaultKeychainManager(service: "com.example.keys")   // or CryptoVaultKeychainManager()

try store.save(encrypted, account: "aes.key.1")    // never overwrites
let saved = try store.load(account: "aes.key.1")   // nil if the account is empty
try store.delete(account: "aes.key.1")             // no error if already empty
```

Items stay on this device, are readable while it is unlocked and never sync. A second `save` to an account throws `keyAlreadyExists`, so `delete` first to replace an item. An empty service or account throws `invalidConfiguration` and any other Keychain failure throws `storageFailed`.

### CryptoVaultSEKeyManager

```swift
let manager = CryptoVaultSEKeyManager()

guard manager.isSecureEnclaveAvailable() else {
    // The Simulator and some devices. Your app decides what to do here.
    throw CryptoVaultError.hardwareUnavailable
}

// ECIES, ECDSA and ECDH share one set of tags.
let exists = try manager.containsKey(tag: "com.example.signing")
```

Neither call reads a private key, so neither asks for the user.

Delete a key to rotate it or to clear it at logout. A missing key is not an error.

```swift
try manager.deleteSecureEnclaveKey(tag: "com.example.signing")
```

Deletion cannot be undone. Data encrypted to a deleted `CryptoVaultECIES` key can never be decrypted. Both calls throw `invalidConfiguration` for an empty tag.

## Errors

Every failure the library reports is a `CryptoVaultError`. Failures caused by untrusted input carry no detail, so a caller cannot learn which check failed.

```swift
let ecies = CryptoVaultECIES()

do {
    let secret = try ecies.decrypt(encrypted, tag: "com.example.keys.wrap")
    print("opened \(secret.count) bytes")
} catch CryptoVaultError.keyLocked {
    // The device is locked. Try again after the user unlocks.
} catch CryptoVaultError.userAuthenticationFailed {
    // The key is intact. Ask the user again.
} catch CryptoVaultError.keyUnavailable {
    // No key has this tag. The secret cannot be recovered: fetch or create it again.
} catch CryptoVaultError.decryptionFailed {
    // The key exists, but the bytes do not open. Keep the key and check the bytes.
}
```

| Case | Thrown by |
|------|-----------|
| `invalidKey` | `CryptoVaultAES.encrypt`, key is not 256 bits |
| `decryptionFailed` | `CryptoVaultAES.decrypt`, `CryptoVaultHPKE.open`, `CryptoVaultRSAOaep.decrypt`, `CryptoVaultECIES.decrypt` |
| `encryptionFailed` | `CryptoVaultHPKE.seal`, `CryptoVaultRSAOaep.encrypt` |
| `wrappingFailed` | `CryptoVaultECIES.encrypt(_:publicKey:)` |
| `signingFailed` | `sign` on Ed25519, ECDSA and RSA-PSS |
| `verificationFailed` | `verify` on Ed25519, ECDSA and RSA-PSS |
| `keyAgreementFailed` | `sharedSecret` on X25519 and ECDH |
| `keyUnavailable` | A call with a tag that has no key, RSA `publicKey(privateKey:)` |
| `keyLocked` | A call with a tag, or `CryptoVaultKeychainManager.save` and `load`, while the device is locked |
| `keyAlreadyExists` | `generateSecureEnclaveKey`, `CryptoVaultKeychainManager.save` |
| `hardwareUnavailable` | `generateSecureEnclaveKey` without a Secure Enclave |
| `userAuthenticationFailed` | Decrypt, sign and agreement with a tag, cancelled or failed user prompt |
| `invalidConfiguration` | Empty tag, service or account |
| `storageFailed` | The Keychain or the Security framework failed, including RSA `generateKeyPair` |

## Example app

`Example/example.xcodeproj` runs each scheme. Every folder under `Example/example/` has a `*Demo.swift` with the calls and, where the app has its own choices to make, a `*Contract.swift`.

## Limits your app has to handle

- Rotate an AES key before about 2^32 messages. Do the same for a derived key, with the limit your contract sets.
- Use one key for one purpose.
- Keep keys in the Keychain or encrypt them to a Secure Enclave key. Never hard-code or log a key.
- The library has no replay protection, ordering or sender identity. Put a message ID or sequence number in `aad` or in the signed bytes.
- Do not encrypt a large file as one message. For large data, sign a digest.
- Swift cannot zero `Data` or `SymmetricKey` reliably. Keep secrets in the narrowest scope.
- A Secure Enclave key can be lost, for example after a restore to another device. A lost signing key has to be replaced and its public key registered again. A lost `CryptoVaultECIES` key takes every secret encrypted to it, so never keep data whose only copy depends on one.
- The Secure Enclave protects a secret at rest. After loading, the secret is plain bytes in memory.
- Apple's ECIES takes no associated data, so the encrypted bytes are not bound to a record or a label. If that matters, put the context inside the secret or in your own authenticated envelope.
- `CryptoVaultECIES` encrypted bytes open on Apple platforms only. A server cannot decrypt them.

## Tests

```bash
swift test
```

[DEVELOPMENT.md](DEVELOPMENT.md) has the full checks, including the ones that need a device.

## License

MIT. See [LICENSE](LICENSE).

## Disclaimer

This software is provided as is, without warranty of any kind. Review it against your own security requirements before use.
