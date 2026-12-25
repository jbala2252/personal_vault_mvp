# Phase 9 — native build integration and security validation

## Scope

This phase adds reproducible Rust native-library build scripts, platform
packaging instructions, CI build/test jobs, cryptographic integration tests,
SQLCipher 4/FTS5 checks, migration-resume tests, lock cleanup tests, and the
application's full encrypted database backup/restore actions.

This is an implementation and CI definition milestone. CI has not been run
from this generation environment; no platform is certified as passing yet.

## 1. Rust native builds

Rust crate: `rust/vault_crypto_core`, ABI version 2.

| Platform | Build target(s) | Output |
|---|---|---|
| Android | `arm64-v8a`, `armeabi-v7a`, `x86_64` | `libvault_crypto_core.so` per ABI |
| Windows | `x86_64-pc-windows-msvc` | `vault_crypto_core.dll` |
| macOS | `aarch64-apple-darwin`, `x86_64-apple-darwin` | universal `libvault_crypto_core.dylib` |

Commands:

```bash
cargo test --workspace --manifest-path rust/Cargo.toml
cargo clippy --workspace --manifest-path rust/Cargo.toml --all-targets -- -D warnings
bash scripts/build_rust_android.sh
bash scripts/build_rust_macos.sh
```

Windows PowerShell:

```powershell
./scripts/build_rust_windows.ps1
```

Packaging steps, platform-folder generation and the macOS user-selected read/write file-picker entitlement are in `native/packaging/README.md`.
The original MVP ZIP did not contain generated Flutter platform folders. Run
`flutter create --platforms=android,windows,macos .` before local platform builds.

## 2. SQLCipher 4 and FTS5

`sqlite3` is pinned to 3.9.3 for this source milestone and configured with
`source: sqlcipher4`. The database open path now rejects missing/non-v4
`PRAGMA cipher_version` and performs an actual temporary FTS5 virtual-table
creation/drop. `sqlite_compileoption_used('ENABLE_FTS5')` is advisory only;
the virtual-table probe is authoritative.

The package's published build-hook documentation states FTS5 is enabled in
its standard native build options and warns that SQLCipher may silently fall
back to system SQLite if native assets fail to load. Runtime cipher-version
and FTS5 probes therefore remain mandatory. Review SQLCipher Community Edition
licensing obligations for the intended distribution model before shipping.

## 3. Migration interruption and record security tests

Added `test/storage/vault_persistence_session_security_test.dart`:

- Simulates process interruption after one legacy entry has committed, reopens
  the database and resumes migration; verifies exactly two unique records.
- Alters the wrapped-DEK nonce stored in an encrypted record and verifies the
  authenticated read fails.
- Verifies the persistence session rejects operations after lock cleanup.

The test crypto provider uses the maintained Dart cryptography package and is
strictly test-only. Production application code continues to require Rust ABI
v2.

Rust unit tests exercise ABI version, CSPRNG output, AES-GCM round-trip,
wrong-AAD rejection, ciphertext tampering and wrapped-DEK context rejection.
A Flutter FFI integration test exercises the built shared library through the
Dart ABI adapter.

## 4. Lock cleanup

`IsolatedSqlCipherVaultDatabase` now becomes permanently closed after
`closeAndPurge`; later requests cannot silently spawn a fresh worker isolate.
The worker closes/checkpoints SQLCipher, purges its retained key, and is
terminated. This is best-effort memory hygiene, not a guarantee that all Dart
VM/native copies have been erased.

## 5. Full SQLCipher backup/restore

Backup now requests a consistent SQLCipher snapshot through `VACUUM INTO` on
the database worker, verifies the snapshot as SQLCipher 4 and integrity-checks
it, then encrypts the snapshot with the Phase 6 passphrase envelope. Restore verification and replacement run in a one-shot worker isolate rather than blocking the Flutter UI isolate. The UI
uses the native file picker to save a `.pvbackup` file.

Restore selects a `.pvbackup`, checks the passphrase and vault ID, decrypts the
SQLCipher snapshot in memory, closes the active worker, validates and atomically
replaces the local database file, then reopens the vault and reloads entries.
The backup is tied to a stable opaque `vaultId` stored in the vault envelope.
Older envelopes receive a generated ID at unlock and are rewritten.

Limits and safeguards:

- Snapshot maximum remains 64 MiB minus the AES-GCM tag due to the current Rust
  AEAD ABI input limit. Larger vaults require chunked authenticated backup v2.
- Restore only accepts a backup for the currently unlocked vault ID and uses
  the currently unlocked vault root key to validate the restored SQLCipher DB.
  Clean-device recovery still requires restoring/unlocking the vault envelope
  and recovery key through the separately documented recovery flow.
- Backup passphrase is not the master password; store it separately.
- Dart strings and file-picker buffers cannot be reliably zeroized. The restore worker explicitly overwrites its byte-array copies on completion, but VM/runtime copies cannot be proven erased.
- Backup/restore must be tested with forced process termination and disk-full
  conditions before production use.

## 6. CI

`.github/workflows/native-security.yml` defines:

- Rust unit tests and Clippy.
- Linux Rust FFI + SQLCipher/FTS5 + Flutter test run.
- Android Rust ABI builds for three ABIs and a Flutter debug APK build.
- Windows x64 Rust build, FFI/SQLCipher tests and Flutter debug build.
- macOS universal Rust build, FFI/SQLCipher tests, Flutter debug build and
  dylib embedding.

These jobs are executable definitions only. They have not run in this
container. The Rust workspace currently has no committed `Cargo.lock`, and this ZIP has no generated `pubspec.lock`; generate and review both after successful dependency resolution, then commit them before relying on repeatable release builds. Review action versions, NDK provisioning, macOS signing and Flutter
platform generation in the first CI run.

## 7. Acceptance gates before real data

- [ ] Generate, review and commit `rust/Cargo.lock` and `pubspec.lock` after successful dependency resolution.
- [ ] CI green on Linux, Android, Windows and macOS.
- [ ] Rust ABI v2 symbols and crypto integration tests pass on each desktop
      target; Android runtime tests pass on physical/emulated arm64 device.
- [ ] SQLCipher 4.21.x and FTS5 probes pass on Android, Windows and macOS.
- [ ] Wrong database key fails closed on each platform.
- [ ] Interrupted migration test passes; also test kill/power-loss at every
      per-record commit boundary on real devices.
- [ ] Tamper tests pass for ciphertext, tag, wrapped DEK, wrapping nonce,
      record ID, category and key epoch.
- [ ] Backup/restore succeeds after lock/restart and restores all revisions;
      wrong passphrase, wrong vault ID, corrupt envelope and corrupt database
      all fail without destroying the previous database.
- [ ] Validate backup/restore under disk-full and abrupt process termination.
- [ ] Verify Android Keystore, Windows secure storage and macOS Keychain
      semantics independently; do not infer TPM/Secure Enclave guarantees from
      the cross-platform Dart API.
- [ ] Independent security review and clean-device restore drill completed.

Do not store real Aadhaar/PAN/passport records, credentials or other sensitive
material until these gates pass.
