# FilzaLock Packaging & Release Scripts

All production packaging scripts omit `--win-console` so `FilzaLock.exe` is compiled as a native Windows GUI-subsystem (`IMAGE_SUBSYSTEM_WINDOWS_GUI`) executable with no terminal window.

| Script | Elevation | Purpose |
|---|---|---|
| `build-installer.ps1` | No | Runs `mvn package`, publishes `FilzaLockService` (`win-x64`), builds GUI-only `jpackage` `app-image` or WiX `exe`/`msi` installer, and generates `SHA256SUMS.txt`. |
| `service-install.ps1` | **Admin** | Installs `FilzaLockService` under `NT AUTHORITY\LocalService` with unrestricted service SID, auto-start, crash recovery (`restart/5s/15s/60s`), and explicit user SID binding. |
| `service-uninstall.ps1` | **Admin** | Stops and removes the `FilzaLockService` SCM entry while preserving `%LOCALAPPDATA%\FilzaLock`, vaults, and `%ProgramData%\FilzaLock`. |
| `sign-artifacts.ps1` | No | Authenticode-signs binaries using `signtool.exe` with env-var credentials (`FLZ_SIGN_CERT_PATH` / `FLZ_SIGN_THUMBPRINT`) and runs `signtool verify /pa /all`. Never hardcodes keys or passwords. |
| `generate-sbom.ps1` | No | Emits a deterministic CycloneDX 1.5 JSON SBOM (`sbom-cyclonedx.json`) with SHA-256 hashes for all staged JAR dependencies. |

See [../BUILD.md](../BUILD.md), [../docs/guides/INSTALLATION.md](../docs/guides/INSTALLATION.md), and [../docs/release/RELEASE_CHECKLIST.md](../docs/release/RELEASE_CHECKLIST.md) for usage and release gates.
