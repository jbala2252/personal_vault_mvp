# Personal Vault — v0.3 development build

A local-first Flutter vault prototype for Android, Windows and macOS. The vault payload is encrypted locally. The application does not send data to a server.

## Included in this source milestone

- AES-256-GCM authenticated encryption using the `cryptography` package.
- Argon2id key derivation (64 MiB, 3 iterations, parallelism 2) with a random 128-bit salt.
- Random 256-bit vault data key, wrapped separately by the master-password-derived key and a one-time recovery key.
- Recovery key shown once at vault creation; store it offline. Anyone with it can unlock the vault.
- Master password change without re-encrypting every record.
- Add, edit, delete, search and view entries for websites, bank details, card/PIN records, API keys and secure notes.
- Cryptographically random password generator.
- Clipboard clear after 30 seconds; manual lock and five-minute idle lock.
- Best-effort key clearing when locking (Dart VM memory cannot be reliably zeroized).
- Device-local convenience unlock using `local_auth` and `flutter_secure_storage`:
  - Android: biometric-protected secure storage.
  - Windows: Windows Hello prompt before reading the OS-protected user secret store.
  - macOS: Touch ID prompt before reading the OS Keychain.
- Encrypted `.pvault` export and password-verified restore. Exported file contains only the encrypted envelope.
- Atomic-ish local file replacement with a temporary file and backup.

## Explicitly not complete / not production-ready

- Google Drive OAuth and synchronization are not implemented. This requires Google Cloud OAuth client registration, platform-specific client IDs, API enablement, consent-screen configuration and testing. The future sync must upload ciphertext only, use the narrow `drive.file` scope, and handle conflict/rollback protection.
- Device unlock is convenience authentication, not a substitute for the master password or recovery key. Windows/macOS use a native authentication prompt before reading OS-protected storage; it is not a custom hardware-bound key-wrapping implementation. Android uses the biometric-protected storage mode from `flutter_secure_storage`.
- No independent cryptographic audit, penetration test, formal rollback protection, multi-device merge engine, secure autofill/browser extension, or release signing has been completed.
- No APK, Windows installer, or signed macOS app is included. Builds must be made and tested on supported hosts.

**Do not store real bank passwords, card PINs, UPI PINs or production secrets in this development build.** It is not a reviewed production password manager.

## Requirements

- Flutter/Dart compatible with Dart 3.10 or newer.
- Android Studio and Android SDK for Android builds.
- Windows 10+ for Windows builds.
- macOS 10.15+ and Xcode for macOS builds (macOS apps must be built on macOS).

## Generate platform scaffolding

From this directory:

```bash
flutter create --project-name personal_vault --platforms=android,windows,macos .
flutter pub get
```

### Android setup

`local_auth` requires a `FlutterFragmentActivity`. In `android/app/src/main/kotlin/<your-package>/MainActivity.kt`, use:

```kotlin
package your.package.name

import io.flutter.embedding.android.FlutterFragmentActivity

class MainActivity : FlutterFragmentActivity()
```

Add this permission inside the `<manifest>` element in `android/app/src/main/AndroidManifest.xml`:

```xml
<uses-permission android:name="android.permission.USE_BIOMETRIC" />
```

Set Android `minSdk` to at least 24 for the current `local_auth` release. Confirm the generated Gradle configuration uses a compatible compile SDK and Kotlin/AGP version.

### macOS setup

Follow the `local_auth` and `flutter_secure_storage` platform setup instructions for the generated macOS Runner. If you enable Keychain Sharing, configure the required entitlements and provisioning; do not add broad entitlements without a need.

### Windows setup

Enable and configure Windows Hello on the target Windows account. The application uses the native authentication prompt before reading the Windows-protected local credential.

## Run and test

```bash
flutter pub get
flutter analyze
flutter test
flutter run -d <device-id>
```

Build Android APK:

```bash
flutter build apk --release
```

Output: `build/app/outputs/flutter-apk/app-release.apk`.

Build Windows on Windows:

```bash
flutter build windows --release
```

Build macOS on macOS:

```bash
flutter build macos --release
```

## Backup and recovery

- Keep the recovery key offline and separate from the encrypted backup.
- Exported `.pvault` backups remain encrypted, but anyone with the master password or recovery key can unlock them.
- Test restoring a backup before relying on it.
- Never send the recovery key or master password to Google Drive, email, chat, or support.

## Security caveats

- AES-GCM authenticates encrypted content, but by itself does not prevent an attacker from replacing an older valid encrypted vault (rollback). A future cloud sync must track revisions and provide freshness/conflict controls.
- The current local file store uses a temporary file and backup to reduce corruption risk; it is not a transactional database and does not guarantee secure deletion on flash storage.
- Clipboard clearing is best effort; other apps or OS services may capture clipboard content before it is cleared.
- Dart cannot guarantee zeroization of immutable strings, JSON copies, or VM-managed memory.
- An unlocked or compromised endpoint can read secrets while the vault is open.
- Do not use the current build for real credentials until compilation, platform-specific security tests, backup/restore tests and an independent security review are complete.

## Current dependency references

- `cryptography`: AES-GCM and Argon2id primitives.
- `local_auth`: native biometrics / device authentication.
- `flutter_secure_storage`: platform-protected local key storage.
- `file_picker`: native encrypted backup import/export dialogs.
