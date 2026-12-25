$ErrorActionPreference = 'Stop'
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$SourceRoot = Join-Path $ProjectRoot 'native\artifacts\android'
$DestinationRoot = Join-Path $ProjectRoot 'android\app\src\main\jniLibs'

if (-not (Test-Path $SourceRoot)) {
    throw "Android Rust artifacts not found at $SourceRoot. Run scripts\build_rust_android.ps1 first."
}

$Abis = @('arm64-v8a', 'armeabi-v7a', 'x86_64')
foreach ($abi in $Abis) {
    $sourceAbi = Join-Path $SourceRoot $abi
    if (-not (Test-Path $sourceAbi)) {
        throw "Missing Rust output for ABI '$abi' at $sourceAbi. Build all Android targets first."
    }
    $soFiles = Get-ChildItem -Path $sourceAbi -Filter '*.so' -File
    if (-not $soFiles) { throw "No shared libraries found for ABI '$abi'." }
}

New-Item -ItemType Directory -Force -Path $DestinationRoot | Out-Null
foreach ($abi in $Abis) {
    $destinationAbi = Join-Path $DestinationRoot $abi
    New-Item -ItemType Directory -Force -Path $destinationAbi | Out-Null
    Copy-Item -Path (Join-Path $SourceRoot "$abi\*.so") -Destination $destinationAbi -Force
}

Write-Host "Packaged Android Rust libraries into $DestinationRoot" -ForegroundColor Green
Get-ChildItem -Path $DestinationRoot -Recurse -Filter '*.so' | Select-Object FullName, Length
