$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

# MSBuild's GetOutOfDateItems writes .tlog files under deeply nested plugin
# directories. Windows MAX_PATH can be exceeded even when the project path
# itself looks reasonable. Fail early with an actionable message.
$BuildProbe = Join-Path $Root 'build/windows/x64/plugins/flutter_secure_storage_windows/flutter_secure_storage_windows_plugin.dir/Release/flutter_.5308D481.tlog/CustomBuild.command.1.tlog'
if ($BuildProbe.Length -ge 240) {
    throw "Project path is too long for reliable Windows/MSBuild plugin builds ($($BuildProbe.Length) characters). Move the project to a short path such as C:\src\pdv\personal_digital_vault, then rerun this script. Do not build from a deeply nested Downloads/Projects folder."
}

Write-Host 'Step 1/3: Build the Rust crypto DLL...' -ForegroundColor Cyan
& (Join-Path $PSScriptRoot 'build_rust_windows.ps1')
if ($LASTEXITCODE -ne 0) { throw "Rust crypto build failed with exit code $LASTEXITCODE" }

Write-Host 'Step 2/3: Remove stale generated Windows build files...' -ForegroundColor Cyan
$GeneratedWindowsBuild = Join-Path $Root 'build/windows'
if (Test-Path $GeneratedWindowsBuild) {
    Remove-Item $GeneratedWindowsBuild -Recurse -Force
}

Write-Host 'Step 3/3: Build the Flutter Windows application...' -ForegroundColor Cyan
Push-Location $Root
try {
    flutter pub get
    if ($LASTEXITCODE -ne 0) { throw "flutter pub get failed with exit code $LASTEXITCODE" }
    flutter build windows
    if ($LASTEXITCODE -ne 0) { throw "Flutter Windows build failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

Write-Host 'Windows application build completed.' -ForegroundColor Green
