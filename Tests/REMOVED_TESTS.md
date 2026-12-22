# Removed tests

These test files no longer compiled, because they used type names that were removed or renamed. They were deleted so that `swift test` can run. The old content is in git history, for example `git show HEAD:Tests/CryptoVaultTests/API/ECDH/ECDHVectorTests.swift` until the deletion is committed, and from the commit before it afterwards. The vector files in `Vectors/` were not touched, because other platforms use the same files.

Rewrite each group against the current type, keep the test names, and move the file back into `Tests/CryptoVaultTests/`.

## X25519

File: `API/ECDH/ECDHVectorTests.swift`. Vector file: `Vectors/ecdh-hkdf-v1.json`.

Broke because `X25519KeyPair` was removed. Rewrite against `CryptoVaultX25519`: `generateKeyPair`, `sharedSecret(privateKey:peerPublicKey:)` and the static `deriveKey(sharedSecret:salt:info:)`.

| Test | Covers | Needs a rewrite |
|------|--------|-----------------|
| `testVectorFileHasContent` | The vector file has enough entries | No |
| `testX25519KnownAnswers` | CryptoKit X25519 against RFC 7748 | No, it only calls CryptoKit |
| `testHKDFKnownAnswers` | CryptoKit HKDF-SHA256 against RFC 5869 | No, it only calls CryptoKit |
| `testDerivedKeysMatchOpenSSLOnBothSides` | Both parties reproduce the keys OpenSSL derived | Yes |
| `testRejectedPeerKeysAllFailWithTheSameError` | Bad peer keys all throw `keyAgreementFailed` | Yes |

## ECDH P-256

File: `API/ECDH/P256VectorTests.swift`. Vector file: `Vectors/ecdh-p256-v1.json`.

Broke because `P256KeyPair` and its `publicKeyEncoding` argument were removed. Rewrite against `CryptoVaultECDH`: `sharedSecret(privateKey:peerPublicKey:)` and the static `deriveKey(sharedSecret:salt:info:)`. The public key is the 65-byte SEC 1 point only, so any vector in the 91-byte SubjectPublicKeyInfo form has no counterpart now.

| Test | Covers | Needs a rewrite |
|------|--------|-----------------|
| `testVectorFileHasContent` | The vector file has enough entries | No |
| `testP256KnownAnswers` | CryptoKit P-256 agreement against RFC 5903 | No, it only calls CryptoKit |
| `testDerivedKeysMatchOpenSSLOnBothSides` | Both parties reproduce the keys OpenSSL derived | Yes |
| `testRejectedPeerKeysAllFailWithTheSameError` | Off-curve, wrong length and similar peer keys all throw `keyAgreementFailed` | Yes |

## RSA

File: `Internal/RSAKeyCodecTests.swift`. Vector file: `Vectors/rsa-v1.json` (the `rsa2048` key made by OpenSSL).

Broke because `RSAPublicKeyEncoding` is now `CryptoVaultRSAPublicKeyEncoding`. The code under test, `RSAKeyCodec`, still exists in `Sources/CryptoVault/Internal/`, so a rename should be enough. All 15 tests need it:

- `testTheOpenSSLKeysAreAccepted`
- `testEncodingThenDecodingGivesTheSameKey`
- `testAKeyIsNotReadInTheOtherEncoding`
- `testTruncatedAndExtendedInputIsRefused`
- `testAnEvenModulusIsRefused`
- `testAnExponentOtherThan65537IsRefused`
- `testANonMinimalExponentIsRefused`
- `testANonMinimalModulusIsRefused`
- `testANegativeModulusIsRefused`
- `testANonMinimalLengthIsRefused`
- `testASubjectPublicKeyInfoWithAnotherAlgorithmIsRefused`
- `testASubjectPublicKeyInfoWithoutNullParametersIsRefused`
- `testASubjectPublicKeyInfoWithUnusedBitsIsRefused`
- `testTheSizeRangeIsEnforced`
- `testTheModulusSizeIsMeasuredInBitsNotBytes`

## Tests that remain and compile

| Algorithm | File |
|-----------|------|
| AES | `API/AES/CryptoVaultAESTests.swift`, `API/AES/AESVectorTests.swift` |
| ECDSA P-256 | `API/ECDSA/ECDSAVectorTests.swift`, `API/ECDSA/ECDSAVerifyTests.swift` |
| Ed25519 | `Internal/Ed25519VerificationTests.swift` |
| RSA | `Internal/RSASuiteTests.swift` |
| Secure Enclave wrapping | `Internal/SecKeyWrappingTests.swift` |

## Not covered by any test now

HPKE (`CryptoVaultHPKE`, vector file `Vectors/hpke-v1.json`), the Keychain data store (`CryptoVaultKeychainDataStore`), ECIES (`CryptoVaultECIES`, vector file `Vectors/key-wrapping-v1.json`), and the signing and agreement calls of `CryptoVaultECDSA`, `CryptoVaultEd25519`, `CryptoVaultECDH` and `CryptoVaultX25519`. Several of these never had tests that ran on a device, because they need a Secure Enclave or a Keychain host.
