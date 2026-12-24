# Build status — v0.3

## Source implemented in this package

- Local encrypted vault with AES-256-GCM and Argon2id.
- Separate random vault key, master-password wrapping and offline recovery-key wrapping.
- CRUD/search for credential and secret records.
- Password generation, clipboard timeout, idle lock.
- Device-local convenience unlock integration using `local_auth` and `flutter_secure_storage`.
- Encrypted backup export and password-verified restore.

## External work required before the requested complete release

1. **Google Drive sync:** create a Google Cloud project, enable Google Drive API, configure OAuth consent, register Android package/SHA-1 and macOS/Windows OAuth clients, then add the IDs and platform redirect configuration. The application must use `drive.file`, upload ciphertext only, and implement remote revision/conflict and rollback protection. No Google credentials were supplied, so live sync cannot be configured or tested here.
2. **Native key binding:** validate Android biometric-protected storage on real devices. For macOS and Windows, the current source performs local authentication before retrieving a Keychain/DPAPI-protected key; a production release should replace this convenience gate with a platform-native key operation cryptographically requiring user presence.
3. **Native project generation:** run `flutter create` to generate platform runner projects and apply the setup instructions in README.
4. **Build and QA:** run `flutter pub get`, `flutter analyze`, unit/integration tests and release builds on Android, Windows and macOS. This environment does not have Flutter/Dart installed, so no build or test result is claimed.
5. **Release signing:** Android signing keystore, Windows code-signing certificate and Apple Developer signing/notarization are owner-controlled credentials and must be configured by the app owner.
6. **Security assurance:** independent review, threat model, dependency audit, backup/restore testing, device compromise testing and penetration testing remain mandatory before real financial credentials are stored.

## Release gate

This is a development source milestone, not a production password manager. Do not enter real bank, card, UPI or account credentials until the release gates above are satisfied.
