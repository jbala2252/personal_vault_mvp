# Android build on Windows (no WSL)

Use PowerShell from the Flutter project root. WSL is not required.

## Prerequisites

1. Install Android SDK and NDK using Android Studio > SDK Manager > SDK Tools.
2. Install Rust using rustup.
3. Install `cargo-ndk`:

```powershell
cargo install cargo-ndk
```

4. If automatic NDK discovery does not find the installed NDK, set its exact directory:

```powershell
$env:ANDROID_NDK_HOME = "$env:LOCALAPPDATA\Android\Sdk\ndk\<ndk-version>"
```

## Build Rust libraries

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\build_rust_android.ps1
```

The script builds `arm64-v8a`, `armeabi-v7a`, and `x86_64`, installs the corresponding Rust targets, and writes shared libraries under `native\artifacts\android\<abi>`.

## Package Rust libraries into Android app

```powershell
.\scripts\package_rust_android.ps1
```

The script validates that each ABI has at least one `.so` file before copying it into `android\app\src\main\jniLibs`.

## Build APK

```powershell
flutter clean
flutter pub get
flutter analyze
flutter build apk --debug
```

APK output:

`build\app\outputs\flutter-apk\app-debug.apk`

## ARM64-only quick build

For a modern ARM64 phone, the build script can be narrowed to `arm64-v8a` if older 32-bit and emulator support is not required. Keep the package script's ABI list aligned with the build targets.
