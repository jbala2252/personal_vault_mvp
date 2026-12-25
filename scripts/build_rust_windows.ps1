$ErrorActionPreference = 'Stop'

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$RustRoot = Join-Path $Root 'rust'
$Target = 'x86_64-pc-windows-msvc'
$CargoDll = Join-Path $RustRoot "target/$Target/release/vault_crypto_core.dll"
$OutDir = Join-Path $Root 'native/artifacts/windows/x64'
$OutDll = Join-Path $OutDir 'vault_crypto_core.dll'

if (-not (Get-Command rustup -ErrorAction SilentlyContinue)) {
    throw 'Rustup is not installed or not on PATH. Install the Rust MSVC toolchain, reopen PowerShell, and rerun this script.'
}
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw 'Cargo is not installed or not on PATH. Install the Rust MSVC toolchain, reopen PowerShell, and rerun this script.'
}

Write-Host "Ensuring Rust target $Target is installed..." -ForegroundColor Cyan
rustup target add $Target
if ($LASTEXITCODE -ne 0) { throw "rustup target add failed with exit code $LASTEXITCODE" }

Write-Host 'Building Personal Vault Rust crypto core (release, Windows x64)...' -ForegroundColor Cyan
cargo build --manifest-path (Join-Path $RustRoot 'Cargo.toml') --release -p vault_crypto_core --target $Target
if ($LASTEXITCODE -ne 0) { throw "Cargo build failed with exit code $LASTEXITCODE" }
if (-not (Test-Path $CargoDll)) { throw "Cargo reported success but the expected DLL was not created: $CargoDll" }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Copy-Item $CargoDll $OutDll -Force
Write-Host "Rust crypto DLL ready: $OutDll" -ForegroundColor Green
