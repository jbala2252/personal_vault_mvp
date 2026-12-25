# Phase 0 — Foundation and technical validation

**Status: source scaffolding added; platform validation blocked by missing toolchains.**

## Objective

Prove the native boundary, OS key-storage strategy, encrypted local database
packaging and three-platform build path before migrating the existing prototype.

## What this source milestone adds

- A Rust workspace and `vault_crypto_core` native library crate.
- A minimal versioned C ABI (`pvault_abi_version`, `pvault_core_status`).
- A C header documenting the ABI.
- A Dart-side `CryptoProvider` boundary, intentionally not wired into the UI.
- This validation checklist and explicit security status.

The Rust crate contains **no encryption implementation**. Its health method is
only a load/ABI smoke check. It must not be described as a working crypto core.

## Required validation matrix

| Area | Android | Windows | macOS | Exit evidence |
|---|---|---|---|---|
| Flutter runner | Pending | Pending | Pending | Clean debug and release build |
| Rust target build | Pending | Pending | Pending | Native library built for target ABI |
| Dart FFI load | Pending | Pending | Pending | ABI version read as `1` in integration test |
| OS key protection | Android Keystore | CNG/DPAPI/Windows Hello | Keychain/Secure Enclave where supported | User-presence and key lifecycle tests |
| SQLCipher + FTS5 | Pending | Pending | Pending | Encryption-at-rest and FTS5 integration tests |
| Lock cleanup | Pending | Pending | Pending | Connection/cursor/cache/WAL/temp-file test |

## Decisions carried forward from architecture v1.1

1. Flutter + Dart shared client; Android, Windows and macOS are target platforms.
2. Rust owns cryptographic operations and sensitive key handling through a narrow FFI.
3. SQLCipher-backed SQLite with FTS5 is the target local store; exact package and
   licensing remain a technical spike, not an assumed dependency.
4. OS key stores protect device-specific key material. Biometrics authorize
   access; biometric templates are never encryption keys.
5. Local vault use must not depend on internet, OAuth or cloud-provider login.
6. Cloud providers are untrusted ciphertext object stores; no plaintext or
   vault keys may be uploaded.
7. No self-hosted backend is introduced.
8. No custom cryptographic algorithms; use maintained, reviewed libraries.
9. FFI does not guarantee zeroization. Minimize copies and plaintext lifetime;
   test allocator, crash-dump, swap and platform behavior.
10. Do not claim production readiness or certification without independent review.

## Exit criteria before Phase 1 migration

- [ ] Flutter/Dart versions pinned and all three platform runners generated.
- [ ] Rust toolchain and Android NDK / Windows MSVC / Xcode targets validated.
- [ ] Native library builds and loads on all three platforms.
- [ ] FFI ABI compatibility test runs on all three platforms.
- [ ] SQLCipher distribution selected after licensing and FTS5 verification.
- [ ] Database key can be provisioned and protected by each platform's OS facility.
- [ ] Lock path closes DB handles, clears caches, handles WAL/temp files and
      purges native secret buffers to the extent supported by the implementation.
- [ ] Threat model and data-flow review updated for the selected dependencies.

## Current execution environment limitation

At the time this milestone was prepared, `flutter`, `dart`, `rustc` and `cargo`
were not present in the execution environment. Therefore no package resolution,
Rust compilation, Flutter analysis, unit test, or platform build is claimed.
Run the commands below on a machine with the toolchains installed.

```bash
cd rust
cargo test --workspace
cargo build --workspace
cd ..
flutter pub get
flutter analyze
flutter test
```

Then generate platform projects if not already present:

```bash
flutter create --project-name personal_vault --platforms=android,windows,macos .
```

Do not run that generation command over an uncommitted working tree without
reviewing the diff first.

## Known prototype gaps not silently carried forward

- The current `VaultCrypto` is Dart-based and must be replaced behind the
  `CryptoProvider` boundary after Rust crypto dependencies and envelope format
  are selected and tested.
- Current payload is encrypted as one JSON blob in a local file; it is not the
  agreed SQLCipher + FTS5 persistence model.
- Current format lacks the final per-object DEK/key-envelope model, explicit
  authenticated context/domain separation and complete schema migration policy.
- Current recovery secret has no agreed checksum/structured recovery-kit UX.
- Current device-unlock implementation is convenience authentication and is
  not yet proof of a hardware-backed key-wrapping design on every platform.
- No trusted-device lifecycle, immutable sync journal, conflict engine or
  rollback protection exists yet.
