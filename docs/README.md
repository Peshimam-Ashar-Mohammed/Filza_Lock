# FilzaLock Documentation Index

## Core Documentation (Repository Root)
- [README.md](../README.md) — Project overview, features, repository layout, and quick start
- [SECURITY.md](../SECURITY.md) — Full security model, cryptographic details, service IPC security, and honest limitations
- [BUILD.md](../BUILD.md) — Prerequisites, Maven/jpackage/.NET build steps, and local data paths
- [CHANGELOG.md](../CHANGELOG.md) — Version history

## Security (`docs/security/`)
- [SECURITY_ARCHITECTURE.md](security/SECURITY_ARCHITECTURE.md) — System architecture diagram and key security design decisions
- [THREAT_MODEL.md](security/THREAT_MODEL.md) — Threat actors, trust boundaries, mitigations, and explicit non-goals

## Operations & Recovery Guides (`docs/guides/`)
- [INSTALLATION.md](guides/INSTALLATION.md) — Per-user GUI install, optional elevated service setup, Explorer menu, and upgrades
- [UNINSTALL.md](guides/UNINSTALL.md) — Safe restoration, service removal, and preserved user data locations
- [RECOVERY_GUIDE.md](guides/RECOVERY_GUIDE.md) — Quick reference for recovering access to locked items and vaults
- [DISASTER_RECOVERY.md](guides/DISASTER_RECOVERY.md) — Step-by-step recovery for GUI/service failure, corrupt DBs, and damaged vaults

## Release & Validation (`docs/release/`)
- [RELEASE_CHECKLIST.md](release/RELEASE_CHECKLIST.md) — Production acceptance gates with current verified vs `NOT VERIFIED` status
- [WINDOWS_VALIDATION_PLAN.md](release/WINDOWS_VALIDATION_PLAN.md) — Reproducible elevated SCM, multi-account, and Windows 10/11 VM test plan

## Historical Audit Archive (`docs/audits/`)
Reports from the initial v1.0.0 development and security remediation cycles:
- [AUDIT_REPORT.md](audits/AUDIT_REPORT.md)
- [SECOND_STAGE_AUDIT_REPORT.md](audits/SECOND_STAGE_AUDIT_REPORT.md)
- [PRODUCTION_READINESS_AUDIT.md](audits/PRODUCTION_READINESS_AUDIT.md)
- [PRODUCTION_READINESS_REPORT.md](audits/PRODUCTION_READINESS_REPORT.md)
- [DEVELOPMENT_REPORT.md](audits/DEVELOPMENT_REPORT.md)

## Component Guides
- [service/FilzaLockService/README.md](../service/FilzaLockService/README.md) — Optional Windows Protection Service architecture and CLI flags
- [packaging/README.md](../packaging/README.md) — Installer, service registration, Authenticode signing, and SBOM scripts
