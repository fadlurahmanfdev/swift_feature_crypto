# CryptoVault

One Swift package for cryptography, so apps do not copy or rewrite crypto code. It builds on Apple CryptoKit and does not implement any cipher itself.

It covers **AES-256-GCM**, **Ed25519 signing** and **X25519 key agreement with HKDF**. More methods will follow.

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

// Any party that holds the public key checks it.
try Ed25519Verifier.verify(signature, for: messageBytes, publicKey: info.publicKey)
```

What the library does:
- It generates the seed from a secure random source and derives the public key from it.
- It wraps the seed with a Secure Enclave key (a software key where there is none) and never stores it in the clear.
- It signs the bytes as given and checks every signature with the strict verification profile before it returns it.
- It never overwrites a key. `deleteKey()` first, then `generateKey()`.
- `Ed25519Verifier.verify` applies the same strict profile for any party. It checks the lengths, the scalar range, small-order and non-canonical points, and throws `CryptoVaultError.verificationFailed` for every failure.

What your app decides:
- The signed-message layout and the label per flow. Build `messageBytes` the way your contract says.
- The key ID, if you use one, and how wide it is. The library has no key ID. To keep several keys, or to rotate, create a signer per `service`.
- The size limit, set in `Ed25519Configuration.maximumMessageByteCount` (1 MiB by default). The library enforces it and throws `messageTooLarge`.
- The payload that carries the signature, the challenge, the freshness window and the replay rule.
- Where the verifying party gets the public key. Never take it from the message it protects.

## X25519 key agreement

Both parties of an exchange use the same two types. The library does not know who is the sender and who is the recipient.

```swift
let pair = X25519KeyPair()                        // give pair.publicKey to the other party
let agreement = try pair.agree(with: peerPublicKey)

// Build salt and info yourself, then derive one key per purpose.
let sendKey = agreement.deriveKey(salt: salt, info: infoForSending)
let replyKey = agreement.deriveKey(salt: salt, info: infoForReplies)

let sealed = try AESGCMCipher.encrypt(message, using: sendKey, authenticating: aad)
```

What the library does:
- It creates the key pair from a secure random source and never exposes the private key.
- A pair agrees once. The private key is dropped on the first `agree(with:)`, whether it succeeds or fails, and a second call throws.
- It rejects a peer key that is not 32 bytes or that CryptoKit cannot decode, and a shared secret that is all zero.
- It derives each key with HKDF-SHA256 and returns 32 bytes as a `SymmetricKey` that `AESGCMCipher` accepts.
- It passes `salt` and `info` to HKDF unchanged. It adds no label and builds no layout.
- It throws `CryptoVaultError.keyAgreementFailed` for every failure and never says why.

What your app decides:
- Who plays which role, and what the roles are called.
- How each public key reaches the other party, and how each side proves who it is. Key agreement authenticates nobody.
- The salt, the label of each flow and the `info` layout. The usual layout is the label, both public keys in a fixed role order, the identifier, the challenge and a purpose, each length-prefixed. Both parties build the same bytes from their own state.
- One purpose, and so one `info`, for every key. Never use one key for two jobs.
- The challenge: lifetime, single use and binding to the identifier.
- The payload around the sealed bytes, and how many messages one derived key may seal.
- Keeping the `X25519KeyPair` in memory until the exchange finishes, when it has two steps. A pair cannot be stored, so a restart ends the exchange.

`Example/example/ECDHContract.swift` shows one app's contract, and `ECDHDemo.swift` runs both roles with the library.

## Limits (your job, not the library's)

- **Count messages.** Rotate an AES key before about 2^32 messages under one key. Do the same for a derived key, with the limit your contract sets.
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
