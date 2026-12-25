# Rust native library packaging

The repository's original MVP ZIP does not contain generated Flutter platform
folders. Generate them locally before packaging:

```powershell
flutter create --platforms=android,windows,macos .
```

Build the Rust shared library on the matching host (Android can be cross-built
from Linux with Android NDK):

- Android: `scripts/build_rust_android.sh`, then
  `scripts/package_rust_android.sh`. This copies ABI folders into
  `android/app/src/main/jniLibs/`.
- Windows x64: run `scripts/build_windows.ps1` to build the Rust crypto DLL and
  then the Flutter app in one command. To build only the DLL, run
  `scripts/build_rust_windows.ps1`, followed by `flutter build windows`. The
  runner post-build step copies the DLL next to the executable.
- macOS universal: `scripts/build_rust_macos.sh`; after `flutter build macos`,
  run `scripts/embed_rust_macos.sh build/macos/Build/Products/Release/personal_vault.app`.
  Sign the dylib and app bundle with the same Developer ID identity before
  distribution (`PVAULT_CODESIGN_IDENTITY`). Ad-hoc signing is not a release
  substitute.

The Android ABI output is expected at `arm64-v8a`, `armeabi-v7a` and `x86_64`.
Windows output currently targets x64 MSVC. macOS output is a universal
arm64+x86_64 dylib. Add ARM64 Windows and other architectures only after CI
coverage is available.

Do not commit generated private signing keys or certificates. The Rust crate
uses RustCrypto primitives and is not independently audited or certified.

## macOS file-picker entitlement

Because Phase 9 uses both `FilePicker.pickFile()` and `FilePicker.saveFile()`,
a sandboxed macOS app needs user-selected read/write access. Add this key to
both `macos/Runner/DebugProfile.entitlements` and
`macos/Runner/Release.entitlements` (or enable App Sandbox → User Selected File
→ Read/Write in Xcode):

```xml
<key>com.apple.security.files.user-selected.read-write</key>
<true/>
```

The `file_picker` Darwin implementation documents that `saveFile()` requires
this read/write entitlement. Do not grant broader filesystem entitlements.
