# CryptoVault

One Swift package for cryptography, so apps do not copy or rewrite crypto code. It builds on Apple CryptoKit and does not implement any cipher itself.

It covers **AES-256-GCM** and **Ed25519 signing**. More methods will follow.

## Flow and contract

The library and your app each own one half.

- **The flow is the library's.** Key size, nonce, strict checks, key storage and a uniform error are the same in every app, so the library does them.
- **The contract is your app's.** Labels, key IDs, identifiers, message layouts, payload formats, size limits, freshness windows and replay rules can differ from app to app. The library takes them as parameters and never picks them for you. It signs and seals the bytes you give it, unchanged.

A value belongs to the library only when the algorithm needs it. CryptoKit's Ed25519 and AES-GCM take no key ID, so the library has none. `Example/example/AppContract.swift` shows one app's contract.

## Install

Swift Package Manager, iOS 16+ / macOS 13+:

```swift
.package(url: "<repository URL>", from: "1.0.0")
```

Then add the `CryptoVault` product to your target.

## AES-256-GCM

```swift
import CryptoVault

let key = AESGCMCipher.generateKey()           // 256-bit, store it in the Keychain

// `aad` is authenticated but not encrypted. You decide what goes in it.
let aad = Data("user-42".utf8)

let sealed = try AESGCMCipher.encrypt(Data("secret".utf8), using: key, authenticating: aad)
let plain  = try AESGCMCipher.decrypt(sealed, using: key, authenticating: aad)
```

What the library does:
- It makes a new random nonce for every message. You never supply one.
- It returns `nonce (12) | ciphertext (n) | tag (16)`, the bytes CryptoKit calls `combined`.
- `encrypt` throws `CryptoVaultError.invalidKey` if the key is not 256 bits.
- `decrypt` throws `CryptoVaultError.decryptionFailed` for every failure and never says why.

What your app decides:
- The payload around the sealed bytes: a version byte, a key ID, a label.
- The `aad` bytes, built the same way on both sides.
- The replay rule, the message limit per key, and when to rotate.

## Ed25519 signing

```swift
// The service names the key. One service holds one key.
let signer = try Ed25519Signer(configuration: Ed25519Configuration(
    service: "com.example.login-key",
    maximumMessageByteCount: 4_096
))
let info = try signer.generateKey()              // send info.publicKey to your server

let signature = try signer.sign(messageBytes)    // 64 bytes
```

What the library does:
- It generates the seed from a secure random source and derives the public key from it.
- It wraps the seed with a Secure Enclave key (a software key where there is none) and never stores it in the clear.
- It signs the bytes as given and checks every signature with the strict verification profile before it returns it.
- It never overwrites a key. `deleteKey()` first, then `generateKey()`.

What your app decides:
- The signed-message layout and the label per flow. Build `messageBytes` the way your contract says.
- The key ID, if you use one, and how wide it is. The library has no key ID. To keep several keys, or to rotate, create a signer per `service`.
- The size limit, set in `Ed25519Configuration.maximumMessageByteCount` (1 MiB by default). The library enforces it and throws `messageTooLarge`.
- The payload that carries the signature, the challenge, the freshness window and the replay rule.

## Limits (your job, not the library's)

- **Count messages.** Rotate an AES key before about 2^32 messages under one key.
- **One key per purpose.**
- **Store keys safely.** Use the Keychain or wrap with a Secure Enclave key. Never hard-code or log a key.
- **No replay protection, ordering or sender identity.** Put a message ID or sequence number in `aad` or in the signed bytes.
- **No large data.** Do not encrypt a large file as one message, and sign a digest of large data.
- **No memory wiping.** Swift cannot zero `Data` or `SymmetricKey` reliably. Keep secrets in the narrowest scope.
- **Key loss.** A reinstall, a restore or a lost Secure Enclave key makes an Ed25519 key unrecoverable. `sign` then throws `keyUnavailable`. Create a new key and register its public key again.

## Tests

```bash
swift test
```

## Disclaimer

This software is provided as is, without warranty of any kind. Review it against your own security requirements before use.
