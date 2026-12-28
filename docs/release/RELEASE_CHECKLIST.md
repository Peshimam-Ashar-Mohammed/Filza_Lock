# FilzaLock Release Checklist (v1.1.0)

Do not publish a release or merge into `main` until every applicable gate is verified with evidence.

## Security Gates
- [x] Standard Lock NTFS owner `WRITE_DAC` limitation honestly documented
- [x] Hard-link detection (`nNumberOfLinks > 1`) implemented and tested on NTFS
- [x] Symlink/reparse-point refusal enforced on both `applyRestrictiveAcl()` and `restoreSnapshot()`
- [x] Service Named Pipe IPC restricts ACLs (no `CreateNewInstance` for non-admin), rejects `Anonymous`/`Network`, verifies caller SID before reading body, caps concurrency (`SemaphoreSlim(16)`), enforces 2s timeout, and rejects remote pipe paths
- [x] Service state store upgraded to **DPAPI-keyed HMAC-SHA256** (constant-time `FixedTimeEquals`, covers `DisplayLabel` and all fields)
- [x] Zero secrets transported over IPC or logged to disk
- [x] Persistent rate limiting covers all authentication and recovery endpoints
- [x] Vault `manifestVersion` rollback warning, negative version rejection, chunk duplication rejection, and 1 MiB streaming tests passed
- [ ] External security review / penetration test of elevated `FilzaLockService` deployment — **NOT VERIFIED**
- [ ] OSV-Scanner CI run on latest branch — **NOT VERIFIED**

## Persistence & Windows Gates
- [x] Single-instance OS `FileLock` + token-authenticated forwarding tested (31/31 JUnit 5 suite)
- [x] GUI shutdown never silently unlocks files or stops the service
- [x] Live `FilzaLockService` console-mode named-pipe IPC + restart persistence tested (8 concurrent clients + fuzz tests)
- [x] Native COM `IShellLinkW` / `IPersistFile` `.lnk` creation canonicalizes 8.3 short paths (e.g., `RUNNER~1` → `runneradmin`), verifies `HRESULT`s, preserves Unicode/double spaces, and spawns zero shells (verified locally with `GetShortPathName` + `Files.isSameFile`)
- [x] Existing `packaging\output\FilzaLock\FilzaLock.exe` PE header verified `IMAGE_SUBSYSTEM_WINDOWS_GUI` (`0x020B`, no console; unsigned)
- [ ] Clean Windows 10 VM install, reboot, fast startup, multi-account tests — **NOT VERIFIED**
- [ ] Clean Windows 11 VM install, reboot, elevated SCM service start/stop/crash recovery — **NOT VERIFIED** (`IsAdmin: False` on current build host)
- [ ] Explorer cascading menu visual verification on Windows 10 & Windows 11 — **NOT VERIFIED**
- [ ] Zero-console verification on clean target machine without dev tools — **NOT VERIFIED**

## Packaging, Signing & Supply Chain
- [x] GUI-only `packaging/build-installer.ps1` omits `--win-console` (regex policy verified)
- [x] `packaging/sign-artifacts.ps1` reads credentials strictly from env vars
- [x] `packaging/generate-sbom.ps1` emits CycloneDX 1.5 JSON with SHA-256 hashes (15 components verified)
- [ ] WiX `.exe`/`.msi` installer built and tested (clean install, upgrade, repair, uninstall) — **NOT VERIFIED** (WiX Toolset not installed on build host)
- [ ] Authenticode code signing with trusted EV/OV certificate — **NOT VERIFIED** (`signtool.exe` and certificate not available; binaries are `NotSigned`)
- [ ] All GitHub Actions CI jobs green on latest fix PR (Windows build, Ubuntu tests, service self-test, OSV-Scanner) — **PENDING CI RUN**
