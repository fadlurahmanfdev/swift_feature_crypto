# CryptoVault

One Swift package for cryptography, so apps do not copy or rewrite crypto code. It builds on Apple CryptoKit and does not implement any cipher itself.

It covers **AES-256-GCM**, **Ed25519 signing**, **ECDSA P-256 signing**, **RSA key wrapping and signing** and **X25519 and P-256 key agreement with HKDF**. RSA uses the Security framework, because CryptoKit has no RSA. It also gives building blocks to protect a key at rest with the Secure Enclave. More methods will follow.

## Flow and contract

The library and your app each own one half.

- **The flow is the library's.** Key size, nonce, strict checks, key storage and a uniform error are the same in every app, so the library does them.
- **The contract is your app's.** Labels, key IDs, identifiers, message layouts, payload formats, size limits, freshness windows and replay rules can differ from app to app. The library takes them as parameters and never picks them for you. It signs and seals the bytes you give it, unchanged.

A value belongs to the library only when the algorithm needs it. CryptoKit's Ed25519, ECDSA and AES-GCM take no key ID, so the library has none. The encodings of an ECDSA signature and public key are your contract, so the library takes them as required parameters with no default. `Example/example/AES/AESContract.swift` and `Shared/DemoEnvelope.swift` show one app's contract.

The same split covers key storage. The library gives separate building blocks (create a wrapping key, wrap, unwrap, save bytes, load bytes). The order of those steps is a flow, and a flow belongs to your app, so the library never chains them. `Example/example/KeyCustody/WrappedKeyContract.swift` shows one app's flow.

### Layers

Each layer uses only the layers below it.

| Layer | Types | Owns |
|-------|-------|------|
| App | Your code, `Example/example/<Scheme>/*Contract.swift` | Flows, labels, key IDs, account names, rotation, payload layouts, limits, policy |
| Schemes with key custody | `Ed25519Signer`, `ECDSASigner`, `RSASigner`, `RSAUnwrappingKey`, `P256AgreementKey` | The scheme's flow and the life of one key |
| Key custody | `WrappingKey`, `KeychainDataStore` | Where key bytes live and how they are protected at rest |
| Primitives | `AESGCMCipher`, `Ed25519Verifier`, `ECDSAVerifier`, `RSAKeyWrapper`, `RSAVerifier`, `X25519KeyPair`, `P256KeyPair`, `HPKECipher`, `KeyWrapper` | The algorithm, strict checks and one uniform error |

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

## ECDSA P-256 signing

Use ECDSA P-256 when the private key must live in the Secure Enclave, or when a peer requires it. The Secure Enclave holds this curve, so the key is created inside the chip and never leaves it. Prefer Ed25519 when the key can live in software.

```swift
// You choose the encodings and the twin policy. There is no default.
let format = ECDSAFormat(publicKey: .subjectPublicKeyInfo, signature: .der, twin: .acceptBoth)

let signer = try ECDSASigner(configuration: ECDSAConfiguration(
    service: "com.example.device-key",
    requireHardware: false,
    maximumMessageByteCount: 4_096,
    format: format
))
let info = try signer.generateKey()              // send info.publicKey and info.protection to your server

let signature = try signer.sign(messageBytes)    // DER here, 64 raw bytes if you chose .raw

// Any party that holds the public key checks it.
try ECDSAVerifier.verify(signature, for: messageBytes, publicKey: info.publicKey, format: format)
```

What the library does:
- It fixes the curve (P-256) and the hash (SHA-256). The message is hashed once, inside the signing call, and you never supply a nonce.
- It creates the key inside the Secure Enclave and keeps only an opaque blob in the Keychain. Where there is no Secure Enclave, it uses a software key wrapped by a non-extractable key and reports `KeyProtection.software`. A hardware key reports `KeyProtection.hardware`.
- It signs the bytes as given and checks every signature before it returns it.
- It never overwrites a key. `deleteKey()` first, then `generateKey()`.
- `ECDSAVerifier.verify` rejects a signature of the wrong length or with a non-strict DER form, a signature where `r` or `s` is outside `[1, n-1]`, and a public key that is off the curve, the point at infinity, on another curve or in the wrong encoding. It throws `CryptoVaultError.verificationFailed` for every failure.
- It enforces your twin policy. For a valid signature `(r, s)` the pair `(r, n-s)` verifies too. Under `requireLowS` the signer returns the lower `s` and the verifier refuses the other.

What your app decides:
- The public key encoding (`x963` or `subjectPublicKeyInfo`), the signature encoding (`raw` or `der`) and the twin policy. Every party uses the same ones.
- Whether a software key is acceptable, and whether to ask for key attestation. The protection level is the device's claim.
- The signed-message layout and the label per flow, the key ID, the payload, the challenge, the freshness window and the replay rule.
- The size limit, set in `ECDSAConfiguration.maximumMessageByteCount`. The library enforces it and throws `messageTooLarge`.
- Where the verifying party gets the public key. Never take it from the message it protects.
- Never use signature bytes as a message ID. Two signatures of one message differ, and each signature has a twin.

`Example/example/ECDSA/ECDSAContract.swift` shows one app's contract, and `ECDSADemo.swift` runs enrollment, login and a role swap with the library, with a log line for each step.

## RSA key wrapping and signing

Use RSA when an existing peer requires it. Prefer HPKE for encryption, and Ed25519 or ECDSA P-256 for signatures, when both sides support them. RSA does two jobs here. It wraps a 256-bit AES key with OAEP, and it signs with PSS. It never encrypts user data: wrap a fresh AES key and encrypt the data with `AESGCMCipher`.

```swift
// You choose every value. There is no default.
let configuration = RSAKeyConfiguration(
    service: "com.example.server-key",
    requireHardware: false,
    userAuthentication: .none,
    modulus: .allow2048Fallback,
    publicKeyEncoding: .subjectPublicKeyInfo
)

// Key transport. The holder of the private key creates it and shares the public key.
let unwrappingKey = try RSAUnwrappingKey(configuration: configuration)
let info = try unwrappingKey.generateKey()       // share info.publicKey, info.modulusBitCount, info.protection

// Any party that holds the public key wraps a fresh AES key and seals the data with it.
let aesKey = AESGCMCipher.generateKey()
let sealed = try AESGCMCipher.encrypt(data, using: aesKey, authenticating: aad)
let wrapped = try RSAKeyWrapper.wrap(aesKey, publicKey: info.publicKey, encoding: .subjectPublicKeyInfo)

// The holder unwraps the key, then opens the data.
let key = try unwrappingKey.unwrap(wrapped)
let opened = try AESGCMCipher.decrypt(sealed, using: key, authenticating: aad)

// Signatures use another key in another slot.
let signer = try RSASigner(configuration: configuration, maximumMessageByteCount: 4_096)
let signingInfo = try signer.generateKey()
let signature = try signer.sign(messageBytes)
try RSAVerifier.verify(signature, for: messageBytes, publicKey: signingInfo.publicKey, encoding: .subjectPublicKeyInfo)
```

What the library does:
- It fixes the suite. OAEP uses SHA-256, MGF1 with SHA-256 and an empty label. PSS uses SHA-256, MGF1 with SHA-256 and a 32-byte salt. The public exponent is 65537. You supply no label, hash or salt. `RSAVectorTests` pins these parameters against OpenSSL, because Apple does not document them.
- It creates a 3072-bit key. Under `allow2048Fallback` it tries 2048 bits when 3072 fails, and it never goes lower. The real size is in `RSAKeyInfo.modulusBitCount`.
- The Secure Enclave cannot hold an RSA key. The library creates the key in software, encrypts the private key with a P-256 key and keeps only the wrapped bytes in the Keychain (this device only, unlocked only, never synced). The P-256 key lives in the Secure Enclave where there is one, and the key reports `KeyProtection.hardwareWrapped`. Otherwise it reports `.software`. The private key is plain bytes in memory for one call.
- It checks every public key: strict DER in the encoding you name, an odd modulus of 2048 to 4096 bits and the exponent 65537. A key that fails is refused.
- `RSAKeyWrapper.wrap` takes a 256-bit key only and returns as many bytes as the modulus. `RSAUnwrappingKey.unwrap` requires that length and a 32-byte result.
- A bad length, bad padding, a wrong unwrapped length and a changed byte all throw `decryptionFailed`. `RSAVerifier.verify` throws `verificationFailed` for every failure, and `RSAKeyWrapper.wrap` throws `wrappingFailed`.
- `RSASigner` signs the bytes as given and checks each signature before it returns it. PSS is randomized, so two signatures of one message differ and both verify.
- The signing key and the unwrapping key live in separate slots, so one RSA key never does both jobs. A key is never overwritten.
- There is no PKCS#1 v1.5 path. A v1.5 signature does not verify.

What your app decides:
- The public key encoding, the modulus policy, `requireHardware` and whether each use asks the user.
- Where the public key comes from. Take it from a registry or a pinned value, never from the message it protects.
- The envelope around the wrapped key, a version and a key ID, and the `aad` for the AES step. OAEP takes no context, so bind the label, the key ID and your identifiers through `aad`.
- The signed-message layout, the label per flow, the challenge, the freshness window, the replay rule and the size limit.
- Which key sizes and protection levels a peer may use. The protection level is the device's claim.
- Rotation, revocation and what to do after `keyUnavailable`.

`generateKey` takes up to a few seconds on a phone, so call it once, off the main thread. RSA has no forward secrecy: a later leak of the private key opens every wrapped key that was recorded.

`Example/example/RSA/RSAContract.swift` shows one app's contract, and `RSADemo.swift` runs both parties with a log line for each step.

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

`Example/example/ECDH/ECDHContract.swift` shows one app's contract, and `ECDHDemo.swift` runs both roles with the library.

### P-256 key agreement

The Secure Enclave holds P-256 keys only, so a party that needs a key agreement key in the enclave uses P-256. `P256KeyPair` is a one-time key pair in memory with the same shape as `X25519KeyPair`. `P256AgreementKey` is a key that stays: it is created inside the Secure Enclave, kept as an opaque blob in the Keychain (this device only), and agrees as often as you call it.

```swift
let key = try P256AgreementKey(configuration: P256AgreementConfiguration(
    service: "com.example.agreement", requireHardware: false,
    publicKeyEncoding: .subjectPublicKeyInfo
))
let info = try key.keyInfo() ?? key.generateKey()   // give info.publicKey (91 bytes) to the other party

let pair = P256KeyPair(publicKeyEncoding: .subjectPublicKeyInfo)   // the other party, with a one-time key
let theirs = try pair.agree(with: info.publicKey).deriveKey(salt: salt, info: infoBytes)
let ours = try key.agree(with: pair.publicKey).deriveKey(salt: salt, info: infoBytes)
```

What the library does:
- It returns a public key in the form you name: `.x963` (the 65-byte SEC 1 uncompressed point, CryptoKit's `x963Representation`) or `.subjectPublicKeyInfo` (91 bytes, a fixed 26-byte header and the point, the form of Android's `getEncoded()`, Java, OpenSSL and CryptoKit's `derRepresentation`).
- It accepts a peer key in either form, as long as it is a point on the curve. A changed header byte, a wrong length, a first point byte other than `0x04` or a point off the curve throws `CryptoVaultError.keyAgreementFailed`, the same error for every failure.
- A `P256KeyPair` agrees once. A `P256AgreementKey` agrees many times and reports `KeyProtection.hardware`, or `.software` where there is no Secure Enclave.
- It derives each key with HKDF-SHA256 and passes `salt` and `info` unchanged.
- A lost or invalidated key throws `CryptoVaultError.keyUnavailable`.

What your app decides is the same as for X25519, plus the service name, `requireHardware`, the form of the public key and how the public key is registered and rotated. Use one form for every party and put that form into `info`. The same key in two forms gives two `info` values and two different keys. A key that stays on one side gives forward secrecy only if the other side uses a one-time key.

`ECDHDemo.secureEnclave()` in the example runs the client with a `P256AgreementKey` and the server with a one-time `P256KeyPair`.

## Protecting keys with the Secure Enclave

The Secure Enclave holds P-256 keys only. It cannot hold an AES key, an Ed25519 seed or an RSA key. To keep such a key safe at rest, the Secure Enclave holds a P-256 wrapping key and your key is encrypted by it. Only the wrapped bytes are stored.

| Key | Where it lives |
|-----|----------------|
| ECDSA P-256 signing key | Inside the Secure Enclave, as an opaque blob (`ECDSASigner`) |
| AES-256 key | Wrapped by a Secure Enclave key (`WrappingKey`), the wrapped bytes saved by `KeychainDataStore` |
| Ed25519 seed | Wrapped by a Secure Enclave key (`Ed25519Signer` does it) |
| X25519 key pair | In memory, for one exchange |
| P-256 agreement key | Inside the Secure Enclave, as an opaque blob (`P256AgreementKey`) |

Where there is no Secure Enclave (the Simulator, some devices), the wrapping key is a non-extractable software key and the library reports `KeyProtection.software`.

```swift
// 1. The wrapping key. The service names it. You choose every option.
let wrappingKey = try WrappingKey(configuration: WrappingKeyConfiguration(
    service: "com.example.aes-wrapping-key",
    requireHardware: false,
    userAuthentication: .none
))
let info = try wrappingKey.generateKey()         // info.protection is .hardware or .software

// 2. A place for bytes. You choose the accessibility.
let store = try KeychainDataStore(
    service: "com.example.aes-key-store",
    accessibility: .whenUnlockedThisDeviceOnly
)

// 3. Your flow: make the key, wrap it, save the wrapped bytes.
let aesKey = AESGCMCipher.generateKey()
let wrapped = try wrappingKey.wrap(aesKey)
try store.save(wrapped, account: "aes.key.1")

// 4. Later: load the wrapped bytes and unwrap. This runs inside the Secure Enclave.
guard let saved = try store.load(account: "aes.key.1") else { return }
let restored = try wrappingKey.unwrapSymmetricKey(saved)

// Any party that holds the public key can wrap to it.
let forPeer = try KeyWrapper.wrap(Data("any secret bytes".utf8), publicKey: info.publicKey)
```

What the library does:
- It creates the wrapping key inside the Secure Enclave, so the private key never leaves the chip. It keeps the Keychain item on this device and never syncs it.
- It fixes the algorithm: ECIES on P-256 with a fresh ephemeral key per call, X9.63 key derivation with SHA-256 and AES-GCM. You supply no nonce. The wrapped form is `ephemeral public key (65) | ciphertext (n) | tag (16)`, so a 32-byte AES key wraps to 113 bytes.
- `KeyWrapper.wrap` checks the public key (65 bytes, uncompressed, on the curve, not the point at infinity) and throws `CryptoVaultError.wrappingFailed` for every failure.
- `unwrap` throws `keyUnavailable` when the key is lost or the bytes were changed, and `userAuthenticationFailed` when the user cancelled the prompt. The key is intact in the second case.
- It never overwrites a wrapping key or a saved item.
- `requireHardware` and any `UserAuthentication` level other than `.none` fail with `hardwareUnavailable` on a device without a Secure Enclave, because a software key cannot ask the user.

What your app decides:
- The order of generate, wrap, save, load and unwrap, and what to retry or clean up when a step fails. The library has no call that does several of them.
- `requireHardware`, the `UserAuthentication` level and the `DataAccessibility` level. Each is a required parameter with no default.
- The account names, the stored layout (a version byte and a key ID, for example), rotation and the message limit per key.
- What to do after `keyUnavailable`. The key is unrecoverable, so create a new wrapping key and a new AES key, and fetch the data again from its source.
- How a wrapped key is tied to a record. The algorithm takes no context bytes. Tie it through the account name, or put the wrapped bytes inside your own authenticated envelope.

`Example/example/KeyCustody/WrappedKeyContract.swift` shows one app's flow and `WrappedKeyDemo.swift` runs it with a log line for each step.

## Limits (your job, not the library's)

- **Count messages.** Rotate an AES key before about 2^32 messages under one key. Do the same for a derived key, with the limit your contract sets.
- **One key per purpose.**
- **Store keys safely.** Use the Keychain or wrap with a Secure Enclave key. Never hard-code or log a key.
- **No replay protection, ordering or sender identity.** Put a message ID or sequence number in `aad` or in the signed bytes.
- **No large data.** Do not encrypt a large file as one message, and sign a digest of large data.
- **No memory wiping.** Swift cannot zero `Data` or `SymmetricKey` reliably. Keep secrets in the narrowest scope.
- **Key loss.** A reinstall, a restore or a lost Secure Enclave key makes an Ed25519, ECDSA or RSA key unrecoverable. `sign` or `unwrap` then throws `keyUnavailable`. Create a new key and register its public key again. The same holds for a wrapping key: every secret it wrapped is gone, so never keep data whose only copy is encrypted under such a secret.
- **A wrapped key is plain after unwrapping.** The Secure Enclave protects a wrapped key at rest, not while it is in memory.
- **Wrapped bytes carry no context.** Apple's ECIES takes no associated data, so the library cannot bind a wrapped key to a record or a label. Your app does it.
- **Wrapped bytes open on Apple platforms only.** A server cannot unwrap them.

## Tests

```bash
swift test
```

## Disclaimer

This software is provided as is, without warranty of any kind. Review it against your own security requirements before use.
