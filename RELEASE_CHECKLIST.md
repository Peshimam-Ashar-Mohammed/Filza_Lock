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
- [x] Single-instance OS `FileLock` + token-authenticated forwarding tested
- [x] GUI shutdown never silently unlocks files or stops the service
- [x] Live `FilzaLockService` console-mode named-pipe IPC + restart persistence tested
- [ ] Clean Windows 10 VM install, reboot, fast startup, multi-account tests — **NOT VERIFIED**
- [ ] Clean Windows 11 VM install, reboot, elevated SCM service start/stop/crash recovery — **NOT VERIFIED**
- [ ] Explorer cascading menu visual verification on Windows 10 & Windows 11 — **NOT VERIFIED**
- [ ] Zero-console verification on clean target machine without dev tools — **NOT VERIFIED**

## Packaging, Signing & Supply Chain
- [x] GUI-only `packaging/build-installer.ps1` omits `--win-console`
- [x] `packaging/sign-artifacts.ps1` reads credentials strictly from env vars
- [x] `packaging/generate-sbom.ps1` emits CycloneDX 1.5 JSON with SHA-256 hashes
- [ ] WiX `.exe`/`.msi` installer built and tested (clean install, upgrade, repair, uninstall) — **NOT VERIFIED** (WiX not installed on build host)
- [ ] Authenticode code signing with trusted EV/OV certificate — **NOT VERIFIED**
- [ ] GitHub Actions CI run URL recorded — **NOT VERIFIED** (branch not pushed)
