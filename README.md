# CryptoVault

One Swift package for cryptography, so apps do not copy or rewrite crypto code. It builds on Apple CryptoKit and does not implement any cipher itself.

It covers **AES-256-GCM**, **Ed25519 signing**, **ECDSA P-256 signing**, **RSA key wrapping and signing** and **X25519 and P-256 key agreement with HKDF**. RSA uses the Security framework, because CryptoKit has no RSA. It also gives building blocks to protect a key at rest with the Secure Enclave. More methods will follow.

## Flow and contract

The library and your app each own one half.

- **The flow is the library's.** Key size, nonce, strict checks, key storage and a uniform error are the same in every app, so the library does them.
- **The contract is your app's.** Labels, key IDs, identifiers, message layouts, payload formats, size limits, freshness windows and replay rules can differ from app to app. The library takes them as parameters and never picks them for you. It signs and seals the bytes you give it, unchanged.

A value belongs to the library only when the algorithm needs it. CryptoKit's Ed25519, ECDSA and AES-GCM take no key ID, so the library has none. The encodings of an ECDSA signature and public key are your contract, so the library takes them as required parameters with no default. `Example/example/AES/AESContract.swift` shows one app's contract.

The same split covers key storage. The library never makes a secret for you. You make the key with its own scheme, for example `CryptoVaultAES.generateKey()`, and hand the bytes to `CryptoVaultSecureEnclaveKeyStore`, which encrypts them to a Secure Enclave key and keeps them in the Keychain. Key generation, account names, rotation and retries are your app's flow. `Example/example/AES/AESDemo.swift` shows one.

### Layers

Each layer uses only the layers below it.

| Layer | Types | Owns |
|-------|-------|------|
| App | Your code, `Example/example/<Scheme>/*Contract.swift` | Flows, labels, key IDs, account names, rotation, payload layouts, limits, policy |
| Schemes with key custody | `CryptoVaultEd25519`, `CryptoVaultECDSA`, `CryptoVaultRSA`, `CryptoVaultECDH`, `CryptoVaultSecureEnclaveKeyStore` | The scheme's flow, the life of its key, and its static halves (verify, wrap) |
| Key custody | `CryptoVaultECIES` (with its static `encrypt`), `CryptoVaultKeychainDataStore` | Where key bytes live and how they are protected at rest |
| Primitives | `CryptoVaultAES`, `CryptoVaultX25519`, `CryptoVaultHPKE` | The algorithm, strict checks and one uniform error |

## Install

Swift Package Manager, iOS 16+ / macOS 13+:

```swift
.package(url: "<repository URL>", from: "1.0.0")
```

Then add the `CryptoVault` product to your target.

## AES-256-GCM

```swift
import CryptoVault

let key = CryptoVaultAES.generateKey()           // 256-bit, store it in the Keychain

// `aad` is authenticated but not encrypted. You decide what goes in it.
let aad = Data("user-42".utf8)

let sealed = try CryptoVaultAES.encrypt(Data("secret".utf8), using: key, authenticating: aad)
let plain  = try CryptoVaultAES.decrypt(sealed, using: key, authenticating: aad)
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
let signer = try CryptoVaultEd25519(configuration: CryptoVaultEd25519Configuration(
    service: "com.example.login-key",
    maximumMessageByteCount: 4_096
))
let info = try signer.generateKey()              // send info.publicKey to your server

let signature = try signer.sign(messageBytes)    // 64 bytes

// Any party that holds the public key checks it.
try CryptoVaultEd25519.verify(signature, for: messageBytes, publicKey: info.publicKey)
```

What the library does:
- It generates the seed from a secure random source and derives the public key from it.
- It wraps the seed with a Secure Enclave key (a software key where there is none) and never stores it in the clear.
- It signs the bytes as given and checks every signature with the strict verification profile before it returns it.
- It never overwrites a key. `deleteKey()` first, then `generateKey()`.
- `CryptoVaultEd25519.verify` applies the same strict profile for any party. It checks the lengths, the scalar range, small-order and non-canonical points, and throws `CryptoVaultError.verificationFailed` for every failure.

What your app decides:
- The signed-message layout and the label per flow. Build `messageBytes` the way your contract says.
- The key ID, if you use one, and how wide it is. The library has no key ID. To keep several keys, or to rotate, create one per `service`.
- The size limit, set in `CryptoVaultEd25519Configuration.maximumMessageByteCount` (1 MiB by default). The library enforces it and throws `messageTooLarge`.
- The payload that carries the signature, the challenge, the freshness window and the replay rule.
- Where the verifying party gets the public key. Never take it from the message it protects.

## ECDSA P-256 signing

Use ECDSA P-256 when the private key must live in the Secure Enclave, or when a peer requires it. The Secure Enclave holds this curve, so the key is created inside the chip and never leaves it. Prefer Ed25519 when the key can live in software.

```swift
// You choose the encodings and the twin policy. There is no default.
let format = CryptoVaultECDSAFormat(publicKey: .subjectPublicKeyInfo, signature: .der, twin: .acceptBoth)

let signer = try CryptoVaultECDSA(configuration: CryptoVaultECDSAConfiguration(
    service: "com.example.device-key",
    requireHardware: false,
    maximumMessageByteCount: 4_096,
    format: format
))
let info = try signer.generateKey()              // send info.publicKey and info.protection to your server

let signature = try signer.sign(messageBytes)    // DER here, 64 raw bytes if you chose .raw

// Any party that holds the public key checks it.
try CryptoVaultECDSA.verify(signature, for: messageBytes, publicKey: info.publicKey, format: format)
```

What the library does:
- It fixes the curve (P-256) and the hash (SHA-256). The message is hashed once, inside the signing call, and you never supply a nonce.
- It creates the key inside the Secure Enclave and keeps only an opaque blob in the Keychain. Where there is no Secure Enclave, it uses a software key wrapped by a non-extractable key and reports `CryptoVaultKeyProtection.software`. A hardware key reports `CryptoVaultKeyProtection.hardware`.
- It signs the bytes as given and checks every signature before it returns it.
- It never overwrites a key. `deleteKey()` first, then `generateKey()`.
- `CryptoVaultECDSA.verify` rejects a signature of the wrong length or with a non-strict DER form, a signature where `r` or `s` is outside `[1, n-1]`, and a public key that is off the curve, the point at infinity, on another curve or in the wrong encoding. It throws `CryptoVaultError.verificationFailed` for every failure.
- It enforces your twin policy. For a valid signature `(r, s)` the pair `(r, n-s)` verifies too. Under `requireLowS` `sign` returns the lower `s` and `verify` refuses the other.

What your app decides:
- The public key encoding (`x963` or `subjectPublicKeyInfo`), the signature encoding (`raw` or `der`) and the twin policy. Every party uses the same ones.
- Whether a software key is acceptable, and whether to ask for key attestation. The protection level is the device's claim.
- The signed-message layout and the label per flow, the key ID, the payload, the challenge, the freshness window and the replay rule.
- The size limit, set in `CryptoVaultECDSAConfiguration.maximumMessageByteCount`. The library enforces it and throws `messageTooLarge`.
- Where the verifying party gets the public key. Never take it from the message it protects.
- Never use signature bytes as a message ID. Two signatures of one message differ, and each signature has a twin.

`CryptoVaultECDSAV2` is the short form. The key is created in the Secure Enclave and found by a tag:

```swift
let ecdsa = CryptoVaultECDSAV2()
let publicKey = try ecdsa.generateKey(tag: "com.example.signing")
let signature = try ecdsa.sign(messageBytes, tag: "com.example.signing")
try CryptoVaultECDSAV2.verify(signature, for: messageBytes, publicKey: publicKey)
```

`Example/example/ECDSA/ECDSADemo.swift` runs this flow with a log line for each step.

## RSA key wrapping and signing

Use RSA when an existing peer requires it. Prefer HPKE for encryption, and Ed25519 or ECDSA P-256 for signatures, when both sides support them. RSA does two jobs here. It wraps a 256-bit AES key with OAEP, and it signs with PSS. It never encrypts user data: wrap a fresh AES key and encrypt the data with `CryptoVaultAES`.

```swift
// You choose every value. There is no default.
let configuration = CryptoVaultRSAConfiguration(
    service: "com.example.server-key",
    requireHardware: false,
    userAuthentication: .none,
    modulus: .allow2048Fallback,
    publicKeyEncoding: .subjectPublicKeyInfo
)

// Key transport. The holder of the private key creates it and shares the public key.
let rsa = try CryptoVaultRSA(configuration: configuration, maximumMessageByteCount: 4_096)
let info = try rsa.generateUnwrappingKey()       // share info.publicKey, info.modulusBitCount, info.protection

// Any party that holds the public key wraps a fresh AES key and seals the data with it.
let aesKey = CryptoVaultAES.generateKey()
let sealed = try CryptoVaultAES.encrypt(data, using: aesKey, authenticating: aad)
let wrapped = try CryptoVaultRSA.wrap(aesKey, publicKey: info.publicKey, encoding: .subjectPublicKeyInfo)

// The holder unwraps the key, then opens the data.
let key = try rsa.unwrap(wrapped)
let opened = try CryptoVaultAES.decrypt(sealed, using: key, authenticating: aad)

// Signatures use another key in another slot of the same class.
let signingInfo = try rsa.generateSigningKey()
let signature = try rsa.sign(messageBytes)
try CryptoVaultRSA.verify(signature, for: messageBytes, publicKey: signingInfo.publicKey, encoding: .subjectPublicKeyInfo)
```

What the library does:
- It fixes the suite. OAEP uses SHA-256, MGF1 with SHA-256 and an empty label. PSS uses SHA-256, MGF1 with SHA-256 and a 32-byte salt. The public exponent is 65537. You supply no label, hash or salt. `RSAVectorTests` pins these parameters against OpenSSL, because Apple does not document them.
- It creates a 3072-bit key. Under `allow2048Fallback` it tries 2048 bits when 3072 fails, and it never goes lower. The real size is in `CryptoVaultRSAKeyInfo.modulusBitCount`.
- The Secure Enclave cannot hold an RSA key. The library creates the key in software, encrypts the private key with a P-256 key and keeps only the wrapped bytes in the Keychain (this device only, unlocked only, never synced). The P-256 key lives in the Secure Enclave where there is one, and the key reports `CryptoVaultKeyProtection.hardwareWrapped`. Otherwise it reports `.software`. The private key is plain bytes in memory for one call.
- It checks every public key: strict DER in the encoding you name, an odd modulus of 2048 to 4096 bits and the exponent 65537. A key that fails is refused.
- `CryptoVaultRSA.wrap` takes a 256-bit key only and returns as many bytes as the modulus. `unwrap` requires that length and a 32-byte result.
- A bad length, bad padding, a wrong unwrapped length and a changed byte all throw `decryptionFailed`. `CryptoVaultRSA.verify` throws `verificationFailed` for every failure, and `CryptoVaultRSA.wrap` throws `wrappingFailed`.
- `CryptoVaultRSA` signs the bytes as given and checks each signature before it returns it. PSS is randomized, so two signatures of one message differ and both verify.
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
let pair = CryptoVaultX25519()                        // give pair.publicKey to the other party
let agreement = try pair.agree(with: peerPublicKey)

// Build salt and info yourself, then derive one key per purpose.
let sendKey = agreement.deriveKey(salt: salt, info: infoForSending)
let replyKey = agreement.deriveKey(salt: salt, info: infoForReplies)

let sealed = try CryptoVaultAES.encrypt(message, using: sendKey, authenticating: aad)
```

What the library does:
- It creates the key pair from a secure random source and never exposes the private key.
- A pair agrees once. The private key is dropped on the first `agree(with:)`, whether it succeeds or fails, and a second call throws.
- It rejects a peer key that is not 32 bytes or that CryptoKit cannot decode, and a shared secret that is all zero.
- It derives each key with HKDF-SHA256 and returns 32 bytes as a `SymmetricKey` that `CryptoVaultAES` accepts.
- It passes `salt` and `info` to HKDF unchanged. It adds no label and builds no layout.
- It throws `CryptoVaultError.keyAgreementFailed` for every failure and never says why.

What your app decides:
- Who plays which role, and what the roles are called.
- How each public key reaches the other party, and how each side proves who it is. Key agreement authenticates nobody.
- The salt, the label of each flow and the `info` layout. The usual layout is the label, both public keys in a fixed role order, the identifier, the challenge and a purpose, each length-prefixed. Both parties build the same bytes from their own state.
- One purpose, and so one `info`, for every key. Never use one key for two jobs.
- The challenge: lifetime, single use and binding to the identifier.
- The payload around the sealed bytes, and how many messages one derived key may seal.
- Keeping the `CryptoVaultX25519` in memory until the exchange finishes, when it has two steps. A pair cannot be stored, so a restart ends the exchange.

`Example/example/ECDH/ECDHContract.swift` shows one app's contract, and `ECDHDemo.swift` runs both roles with the library.

### P-256 key agreement

The Secure Enclave holds P-256 keys only, so a party that needs a key agreement key in the enclave uses P-256. `CryptoVaultECDH` is created inside the Secure Enclave, kept as an opaque blob in the Keychain (this device only), and agrees as often as you call it. For a one-time key, create it, agree once and call `deleteKey`. `CryptoVaultX25519` is the in-memory pair, for apps that do not need the enclave.

```swift
let key = try CryptoVaultECDH(configuration: CryptoVaultECDHConfiguration(
    service: "com.example.agreement", requireHardware: false,
    publicKeyEncoding: .subjectPublicKeyInfo
))
let info = try key.keyInfo() ?? key.generateKey()   // give info.publicKey (91 bytes) to the other party

let other = try CryptoVaultECDH(configuration: CryptoVaultECDHConfiguration(
    service: "com.example.agreement-other", requireHardware: false,
    publicKeyEncoding: .subjectPublicKeyInfo
))
let otherInfo = try other.generateKey()                                       // the other party, with its own key
let theirs = try other.agree(with: info.publicKey).deriveKey(salt: salt, info: infoBytes)
let ours = try key.agree(with: otherInfo.publicKey).deriveKey(salt: salt, info: infoBytes)
```

What the library does:
- It returns a public key in the form you name: `.x963` (the 65-byte SEC 1 uncompressed point, CryptoKit's `x963Representation`) or `.subjectPublicKeyInfo` (91 bytes, a fixed 26-byte header and the point, the form of Android's `getEncoded()`, Java, OpenSSL and CryptoKit's `derRepresentation`).
- It accepts a peer key in either form, as long as it is a point on the curve. A changed header byte, a wrong length, a first point byte other than `0x04` or a point off the curve throws `CryptoVaultError.keyAgreementFailed`, the same error for every failure.
- A `CryptoVaultECDH` agrees many times and reports `CryptoVaultKeyProtection.hardware`, or `.software` where there is no Secure Enclave.
- It derives each key with HKDF-SHA256 and passes `salt` and `info` unchanged.
- A lost or invalidated key throws `CryptoVaultError.keyUnavailable`.

What your app decides is the same as for X25519, plus the service name, `requireHardware`, the form of the public key and how the public key is registered and rotated. Use one form for every party and put that form into `info`. The same key in two forms gives two `info` values and two different keys. A key that stays on one side gives forward secrecy only if the other side deletes its key after each exchange.

`ECDHDemo.secureEnclave()` in the example runs the client with a `CryptoVaultECDH` and the server with a one-time `CryptoVaultECDH` that it deletes after the exchange.

## Protecting keys with the Secure Enclave

The Secure Enclave holds P-256 keys only. It cannot hold an AES key, an Ed25519 seed or an RSA key. To keep such a key safe at rest, the Secure Enclave holds a P-256 key and your key is encrypted to it. Only the encrypted bytes are stored.

| Key | Where it lives |
|-----|----------------|
| ECDSA P-256 signing key | Inside the Secure Enclave, as an opaque blob (`CryptoVaultECDSA`) |
| AES-256 key, or any other secret bytes | Encrypted to a Secure Enclave key, saved in the Keychain (`CryptoVaultSecureEnclaveKeyStore`) |
| Ed25519 seed | Encrypted to a Secure Enclave key (`CryptoVaultEd25519` does it) |
| X25519 key pair | In memory, for one exchange |
| P-256 agreement key | Inside the Secure Enclave, as an opaque blob (`CryptoVaultECDH`) |

Where there is no Secure Enclave (the Simulator, some devices), the key is a non-extractable software key and the library reports `CryptoVaultKeyProtection.software`.

`CryptoVaultSecureEnclaveKeyStore` takes and returns plain `Data`, so it holds a key of any algorithm: an AES key, an Ed25519 seed, an RSA private key. It never looks inside the bytes.

```swift
let store = try CryptoVaultSecureEnclaveKeyStore(configuration: CryptoVaultSecureEnclaveKeyStoreConfiguration(
    service: "com.example.keys",
    requireHardware: false,
    userAuthentication: .none,
    accessibility: .whenUnlockedThisDeviceOnly
))

// Make the key with its own scheme, then save the bytes.
let aesKey = CryptoVaultAES.generateKey()
try store.save(aesKey.withUnsafeBytes { Data($0) }, account: "aes.key.1")

// Later: load decrypts inside the Secure Enclave. nil means nothing is saved.
if let bytes = try store.load(account: "aes.key.1") {
    let restored = SymmetricKey(data: bytes)
}
```

The two pieces it composes are public too. `CryptoVaultECIES` creates the key and decrypts. `CryptoVaultECIES.encrypt(_:publicKey:)` is the other half: any party that holds the public key encrypts to it. `CryptoVaultKeychainDataStore` saves, loads and deletes bytes under an account.

What the library does:
- `save` creates the enclave key on first use, encrypts the bytes to it and saves them. It never generates your secret and never stores it in the clear.
- It fixes the algorithm: ECIES on P-256 with a fresh ephemeral key per call, X9.63 key derivation with SHA-256 and AES-GCM. You supply no nonce. The encrypted form is `ephemeral public key (65) | ciphertext (n) | tag (16)`, so a 32-byte AES key becomes 113 bytes.
- `CryptoVaultECIES.encrypt` checks the public key (65 bytes, uncompressed, on the curve, not the point at infinity) and throws `CryptoVaultError.wrappingFailed` for every failure.
- `load` throws `keyUnavailable` when the key is lost or the bytes were changed, and `userAuthenticationFailed` when the user cancelled the prompt. The key is intact in the second case.
- It never overwrites a key or a saved item: a second `save` to an account throws `keyAlreadyExists`.
- `requireHardware` and any `CryptoVaultUserAuthentication` level other than `.none` fail with `hardwareUnavailable` on a device without a Secure Enclave, because a software key cannot ask the user.

What your app decides:
- The configuration, the account names, what the bytes mean, and a version or key ID around them.
- Rotation, and what to do after `keyUnavailable`: the key is unrecoverable, so create a new key and fetch the data again from its source.
- How an item is tied to a record. The algorithm takes no context bytes, so put the account inside the secret, or inside your own authenticated envelope.

`Example/example/AES/AESDemo.swift` runs this flow with a log line for each step.

## Limits (your job, not the library's)

- **Count messages.** Rotate an AES key before about 2^32 messages under one key. Do the same for a derived key, with the limit your contract sets.
- **One key per purpose.**
- **Store keys safely.** Use the Keychain or encrypt to a Secure Enclave key. Never hard-code or log a key.
- **No replay protection, ordering or sender identity.** Put a message ID or sequence number in `aad` or in the signed bytes.
- **No large data.** Do not encrypt a large file as one message, and sign a digest of large data.
- **No memory wiping.** Swift cannot zero `Data` or `SymmetricKey` reliably. Keep secrets in the narrowest scope.
- **Key loss.** A reinstall, a restore or a lost Secure Enclave key makes an Ed25519, ECDSA or RSA key unrecoverable. `sign` or `unwrap` then throws `keyUnavailable`. Create a new key and register its public key again. The same holds for the Secure Enclave key of `CryptoVaultSecureEnclaveKeyStore`: every secret encrypted to it is gone, so never keep data whose only copy is encrypted under such a secret.
- **A secret is plain after loading.** The Secure Enclave protects it at rest, not while it is in memory.
- **Encrypted bytes carry no context.** Apple's ECIES takes no associated data, so the library cannot bind a saved key to a record or a label. Your app does it.
- **Encrypted bytes open on Apple platforms only.** A server cannot decrypt them.

## Tests

```bash
swift test
```

## Disclaimer

This software is provided as is, without warranty of any kind. Review it against your own security requirements before use.
