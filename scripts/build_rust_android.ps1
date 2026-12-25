$ErrorActionPreference = 'Stop'
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$RustRoot = Join-Path $ProjectRoot 'rust'
$OutputRoot = Join-Path $ProjectRoot 'native\artifacts\android'

function Find-AndroidNdk {
    $candidates = @()
    if ($env:ANDROID_NDK_HOME) { $candidates += $env:ANDROID_NDK_HOME }
    if ($env:ANDROID_NDK_ROOT) { $candidates += $env:ANDROID_NDK_ROOT }
    if ($env:ANDROID_SDK_ROOT) { $candidates += (Join-Path $env:ANDROID_SDK_ROOT 'ndk') }
    if ($env:ANDROID_HOME) { $candidates += (Join-Path $env:ANDROID_HOME 'ndk') }
    $sdk = Join-Path $env:LOCALAPPDATA 'Android\Sdk\ndk'
    if (Test-Path $sdk) { $candidates += $sdk }

    foreach ($candidate in $candidates) {
        if (-not (Test-Path $candidate)) { continue }
        $directToolchain = Join-Path $candidate 'toolchains\llvm\prebuilt\windows-x86_64\bin'
        if (Test-Path $directToolchain) { return (Resolve-Path $candidate).Path }
        $versioned = Get-ChildItem -Path $candidate -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending
        foreach ($version in $versioned) {
            $toolchain = Join-Path $version.FullName 'toolchains\llvm\prebuilt\windows-x86_64\bin'
            if (Test-Path $toolchain) { return $version.FullName }
        }
    }
    throw 'Android NDK not found. Install it from Android Studio > SDK Manager > SDK Tools, then set ANDROID_NDK_HOME.'
}

$Ndk = Find-AndroidNdk
$ToolchainBin = Join-Path $Ndk 'toolchains\llvm\prebuilt\windows-x86_64\bin'
$env:ANDROID_NDK_HOME = $Ndk
$env:ANDROID_NDK_ROOT = $Ndk
$env:PATH = "$ToolchainBin;$env:PATH"

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'Rust cargo is not on PATH. Install Rust using rustup.' }
if (-not (Get-Command cargo-ndk -ErrorAction SilentlyContinue)) {
    throw 'cargo-ndk is not installed. Run: cargo install cargo-ndk'
}

$Targets = @(
    @{ Abi = 'arm64-v8a'; Rust = 'aarch64-linux-android' },
    @{ Abi = 'armeabi-v7a'; Rust = 'armv7-linux-androideabi' },
    @{ Abi = 'x86_64'; Rust = 'x86_64-linux-android' }
)

Write-Host "Using Android NDK: $Ndk"
New-Item -ItemType Directory -Force -Path $OutputRoot | Out-Null
Push-Location $RustRoot
try {
    foreach ($target in $Targets) {
        Write-Host "`n==> Building $($target.Abi) ($($target.Rust))" -ForegroundColor Cyan
        & rustup target add $target.Rust
        if ($LASTEXITCODE -ne 0) { throw "rustup target installation failed for $($target.Rust)" }
        & cargo ndk -t $target.Abi -o $OutputRoot build --release -p vault_crypto_core
        if ($LASTEXITCODE -ne 0) { throw "Rust Android build failed for $($target.Abi)" }
    }
}
finally {
    Pop-Location
}

Write-Host "`nRust Android build completed. Artifacts: $OutputRoot" -ForegroundColor Green
