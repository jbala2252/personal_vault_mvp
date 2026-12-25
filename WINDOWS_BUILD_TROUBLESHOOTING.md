# Windows build troubleshooting

## MSB4018 / DirectoryNotFoundException in `*.tlog`

This is commonly caused by the generated MSBuild tracking path exceeding the legacy Windows path limit. Deep Flutter plugin build trees can push an otherwise valid project path over 260 characters. The reported `CustomBuild.command.1.tlog` path is 262 characters, so this is the leading cause of the supplied failure.

1. Move/extract the project to a short local path, for example `C:\src\pdv\personal_digital_vault`.
2. Open PowerShell in that folder.
3. Run `Set-ExecutionPolicy -Scope Process Bypass`.
4. Run `./scripts/build_windows.ps1`. The script checks path length, builds the Rust DLL, removes stale generated `build/windows` files, resolves Flutter packages, and rebuilds.

The `Nuget.exe not found, trying to download or use cached version` line is usually a fallback/status message, not the exception shown here. If the build later fails with an explicit NuGet download or package restore error, install NuGet or ensure the machine can reach the NuGet package source.

Do not delete the vault's application data. The script removes only generated `build/windows` output.
