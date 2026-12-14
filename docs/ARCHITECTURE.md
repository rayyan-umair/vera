# Architecture

```
VERA/
├── src/Vera.Core/              models, fingerprints, canonical hashing (no OS calls)
├── src/Vera.Engine/            POSIX and Windows access engines, 23 rules, scoring, lifecycle, diff, Discovery (pure)
├── src/Vera.Collect.Linux/     statx, POSIX ACLs, capabilities, attributes, NSS, shadow, sudoers, SSH keys, mounts, Samba, NFS
├── src/Vera.Collect.Windows/   descriptors (SDDL and binary parser in pure C#), streams, shares, users and groups, audit policy, Authz oracle
├── src/Vera.Bundle/            .vbundle: manifest, gzip JSON lines per table, SHA256SUMS, optional ECDSA P-256 signature
├── src/Vera.Data/              SQLite over the OS copy (libsqlite3 / winsqlite3), reflection mapper, repositories
├── src/Vera.Timeline/          auditd, auth log, journald JSON, wtmp and Windows event XML parsers; live readers
├── src/Vera.Reports/           executive summary, findings report, control coverage, review record, CSV/JSON, evidence pack
├── src/Vera.Ai/                optional explainer; redaction with stable placeholders; off by default
├── src/Vera.Lab/               the Windows lab as a deterministic fixture
├── src/Vera.Setup/             settings file, secret store (DPAPI / 0600), setup wizard served on 127.0.0.1, schedules
├── src/Vera.Integrations/      Slack, Teams, email, webhook, Splunk HEC, syslog, Jira, ServiceNow
├── src/Vera.Cli/               `vera`: collect, remote, import, analyze, findings, access, discover, timeline, report…
├── src/Vera.App/               Avalonia desktop app (the only project with package dependencies)
├── tests/Vera.Tests/           dependency-free runner: unit, property, kernel-oracle, Authz-oracle and lab tests
├── config/                     rules.json, baselines, discovery-queries.json, control-mappings.json, ai.json
└── lab/                        Linux and Windows lab seed/fix/reset scripts, run-demo.sh
```

## Dependency rule

Every project depends on Core. Engine depends on nothing else and makes no OS calls. Nothing in Engine calls Ai; Ai can read findings but has no write path to them. Only `Vera.App` uses packages.

## Data flow

1. A collector walks the file system and writes a `ScanData`: objects, unique permission sets (by SHA-256), principals, memberships, shares, mounts, sudo rules, SSH keys, scan errors and timeline events.
2. `ScanBundle.Write` seals it: one gzip JSON-lines file per table, a manifest with the snapshot hash, `SHA256SUMS`, and optionally an ECDSA P-256 signature over `SHA256SUMS`.
3. `vera import` verifies the bundle and stores it in SQLite.
4. `Analyzer.Analyze` runs the rules for the host's platform, scores each observation (impact from classification × likelihood from the rule, +1 when reachable over an open share), and applies the result to the findings register.
5. The register's state machine raises new findings, moves Remediated to Verified or Verification failed, reopens regressions, and expires risk acceptances. People can set only Remediation planned, Remediated, Risk accepted and Closed.

## Permission model

One table serves both platforms. A Windows ACE and a POSIX ACL entry are both a `PermissionEntry` (kind, principal, bits, flags, inherited). Linux mode bits are always stored as `UserObj` / `GroupObj` / `Other` entries, so a file without an ACL still has three entries. Principal IDs are SIDs on Windows and `uid:N` / `gid:N` on Linux.

## Access engines

**Linux** (`PosixAccess`): owner → named user (masked) → group class (masked; any matching entry; never falls through to other) → other. Every ancestor folder must grant search. The sticky bit limits deletes. Root bypasses DAC except on read-only mounts and immutable files, and needs one execute bit to run a file. **When the mask is empty, Linux skips the ACL and uses the mode bits** (fs/namei.c `acl_permission_check`); VERA does the same.

**Windows** (`WindowsAccess`): owner rights (unless an OWNER RIGHTS ACE exists), then the DACL in stored order, skipping inherit-only ACEs; deny settles bits not yet granted; undecided bits are denied. Delete is allowed through Delete on the object or Delete child on the parent. Network mode intersects the share ACL.

Both engines return, for every right, the deciding entry and the shortest membership path: the why-chain.

## Verification

`FindingRegister.WhyNotVerifiable` returns a reason whenever the scan cannot prove the condition is gone: the rule could not evaluate, the target is outside the roots or beyond the depth limit, the target or a parent could not be read, or host-level data came from a non-elevated scan. A removed object counts as fixed only when its parent folder was read cleanly.
