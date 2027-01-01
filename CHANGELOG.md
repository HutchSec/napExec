# Changelog

All notable changes to napExec are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [0.3.0] - 2027-01-01

### Added
- `--quick`: validate the supplied credentials against every service and flag
  local-admin (`Pwn3d!`), printing results straight to the screen. Runs only
  the `spray` phase, writes no report files, creates no output directory, and
  skips BloodHound and the nxc DB read. The lockout governor still applies.

## [0.2.0] - 2026-12-29

### Added
- **Coercion → relay helper** (`napexec-relay`): stands up Impacket's
  `ntlmrelayx` (SMB or LDAP mode) and triggers NetExec's `coerce_plus`
  toward the listener. Supports RBCD (`--delegate-access`), DCSync escalation
  (`--escalate-user`), SOCKS/interactive SMB sessions, and `--dry-run`.
- **BloodHound collection + ingest** (`napexec-bloodhound`, and `--bloodhound`
  in the main CLI): auto-runs the nxc BloodHound collector after the
  authenticated phases and drops the ZIP in the report dir. Optional,
  best-effort upload into BloodHound CE via its signed file-upload API.
- Test suite (`pytest`), GitHub Actions CI (lint + test + build matrix),
  `ruff` config, `Makefile`, `CONTRIBUTING.md`, and `.gitignore`.

## [0.1.0] - 2026-12-29

### Added
- Initial release: phased NetExec orchestration (`enum`, `spray`, `enum-auth`,
  opt-in `active`), stdout parser, nxc SQLite DB harvester, lockout governor,
  result aggregation, and console/JSON/CSV/Markdown/HTML reporting.
