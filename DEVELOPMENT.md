# Development

This repository has no CI. Run these checks on your Mac before you merge and before you tag a release.

## Requirements

- macOS with Xcode. The checks below were run with Xcode 26.4 and Swift 6.3.
- An iOS device for the checks under [On a device](#on-a-device).

## Run the tests

From the repository root:

```bash
swift test
```

The run must end with 0 failures. The Keychain round-trip test is skipped, because `swift test` has no Keychain entitlement.

To run one test class or one test:

```bash
swift test --filter CryptoVaultRSATests
```

```bash
swift test --filter CryptoVaultRSATests/testPssRoundTripAndFailures
```

## Build for iOS

`swift test` runs on macOS, so also build the package for iOS:

```bash
xcodebuild -scheme CryptoVault -destination 'generic/platform=iOS' build
```

Then build the example app:

```bash
xcodebuild -project Example/example.xcodeproj -scheme example -destination 'generic/platform=iOS Simulator' build
```

Xcode may reorder `Example/example.xcodeproj/project.pbxproj`. Revert that change if you did not edit the project.

## Test vectors

The files in `Vectors/` hold known answers from outside sources such as RFCs, NIST and OpenSSL. Do not generate expected values with this package.

## On a device

No automated test covers these. Run `Example/example.xcodeproj` on an iPhone and read its logs. The example app does not use user authentication or key deletion, so call those from your own code.

- [ ] Save, load and delete with `CryptoVaultKeychainManager`.
- [ ] Create a Secure Enclave key, use it and delete it.
- [ ] Use a key with `.userPresence`, then cancel the prompt. Expect `userAuthenticationFailed`.
- [ ] Use a key while the device is locked. Expect `keyLocked`.
- [ ] Change the enrolled Face ID or fingerprints, then use a `.biometryCurrentSet` key. Note which error you get.

## Release

1. Merge into `main`.
2. Update `CHANGELOG.md`.
3. Run the checks above on `main`.
4. Tag and push the version, for example `0.0.1`:

```bash
git tag 0.0.1
```

```bash
git push origin 0.0.1
```
