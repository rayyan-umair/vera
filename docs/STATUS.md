<!--
  VERA - Documentation
  STATUS.md - What is built, what has run where, numbers and known limits

  Author  : Rayyan Umair
  Updated : 2026-12-14
-->

# Status

An honest account of what has been built, what has actually run and where, and what VERA does not do yet.

## What is built, and what has been exercised

| Area | Status | Where |
| --- | --- | --- |
| Core model, both access engines, 23 rules, scoring, lifecycle, diff, Discovery | Built and tested (Linux) | `src/Vera.Core`, `src/Vera.Engine` |
| Ask: plain-language questions (can X do Y, who can, what can X, what changed, findings, root, hidden files), typo-tolerant, answered by the engines with the why-chain | Built and tested; no model, no network | `src/Vera.Engine/Ask.cs`, `vera ask` |
| Linux collector (statx, POSIX ACLs, capabilities, attributes, NSS, shadow, sudoers, SSH keys, mounts, Samba, NFS, packages) | Built, tested against the live kernel | `src/Vera.Collect.Linux` |
| Windows collector (descriptors, SACLs in backup mode, streams, shares, users and groups, audit policy) | Built; compiles everywhere; **not yet run on a Windows machine** | `src/Vera.Collect.Windows` |
| Windows descriptor parser (SDDL and binary) | Built and tested on Linux; pure C# | `src/Vera.Collect.Windows/Sddl.cs` |
| Timeline: auditd, auth log, journald, wtmp, Windows Security log | Parsers tested; Linux reader run live; Windows reader not yet run on Windows | `src/Vera.Timeline` |
| Scan bundle (hashed, optionally signed) and SQLite store | Built and tested | `src/Vera.Bundle`, `src/Vera.Data` |
| Reports and sealed evidence pack | Built and tested | `src/Vera.Reports` |
| Command line (`vera`) | Built; runs the whole demo | `src/Vera.Cli` |
| Optional AI explanations with redaction: Anthropic, OpenAI, Azure OpenAI, self-hosted | Built; request shapes and redaction tested against a local stand-in server; no call made to a real provider | `src/Vera.Ai`, `vera explain` |
| Setup wizard, settings file, secret store, unattended setup, schedules | Built; wizard walked end to end in a browser on Linux; Windows DPAPI and Task Scheduler paths compile but **not yet run on Windows** | `src/Vera.Setup`, `vera setup` |
| Integrations: Slack, Teams, email, webhook, Splunk HEC, syslog, Jira, ServiceNow | Built; payloads, signatures, auth headers and routing tested against local stand-in servers; not yet sent to the real services | `src/Vera.Integrations`, `vera notify` |
| Desktop app (Avalonia, Windows and Linux), with Ask bar (Ctrl+K), light/dark, page transitions | Source complete, view models compile against the engine; **XAML not compiled here** (needs nuget.org) | `src/Vera.App` |
| Demo site: dashboard, risk matrix, command palette, Ask, findings, explorer, setup wizard | Built from the run's real output; its question parser is a port checked against the C# one | `demo/site/` |
| Linux lab, Windows lab, end-to-end demo | Linux lab run live; Windows lab as scripts and as a fixture | `lab/` |

## Numbers from the build machine

Measured on the Ubuntu 24.04 VM VERA was built on (2 vCPU), with the Linux lab seeded:

- **82 tests pass**, 1 skipped (the Windows Authz test, which runs on Windows CI).
- **11,112 access checks against the Linux kernel, 0 disagreements.** Random trees of modes, owners, POSIX ACLs, masks and sticky bits are built on disk, collected, evaluated by VERA, and compared with `access(2)` run as real accounts.
- **Full root file system: about 320,000 objects collected in 2–3 s warm**, and a complete `vera scan` (collect, sign-ready bundle, database, 21 rules) in **under 6 s**. They share **84 unique permission sets**, which is why VERA stores each set once.
- **`vera ask` answers in 1–30 ms** once the scan is loaded (the interactive `vera ask` keeps it loaded).

### Where the time went, and what changed (v0.3.0 → this build)

Measured with `VERA_PROFILE=1`, which prints each stage's time and memory.

| Stage | Before | After | What changed |
| --- | --- | --- | --- |
| File system walk | 8.3 s, 5.3 GB allocated | 1.7 s, 0.31 GB | One `llistxattr` per object instead of 3–4 `lgetxattr` calls with a fresh 4 KB buffer each; permission sets cached by the kernel's raw bytes, so 320k objects build and hash ~80 sets, not 320k |
| Snapshot hash | 0.85 s, 322 MB | 0.6 s, 25 MB | Streams each object straight to UTF-8; a test holds it byte-for-byte to the original definition |
| Bundle + database | 2.4 s in sequence | ~1.9 s, side by side | Written in parallel; gzip `Fastest`; stack-bound SQLite text; compiled accessors instead of reflection |
| Rules | 1.75 s, 985 MB | 0.7 s, 103 MB | Verdicts memoised per permission set; classification memoised per folder; baseline rule lists parsed once |
| **Whole `vera scan`** | **21.3 s** | **5.8 s** | |
- Every seeded problem on both labs produces exactly its finding, and every negative control produces none.

The kernel comparison found one real-world subtlety the textbook algorithm misses: **when a POSIX ACL's mask is empty, Linux skips the ACL entirely and checks the plain mode bits.** A named-group member who is not in the owning group then gets the *other* permissions, not a denial. VERA models this (`PosixAccess.Match`), and the why-chain says so.

## Minimum rights

| Task | Platform | Needs | Without it |
| --- | --- | --- | --- |
| Full file-system view | Linux | root (sudo) | Unreadable folders become scan errors |
| Password and lock state (R12) | Linux | root, for `/etc/shadow` | R12 cannot evaluate those accounts |
| Audit rules and logs (R13, R14, Timeline) | Linux | root | Recorded as cannot evaluate |
| Locked folders and SACLs (R13) | Windows | Administrators; backup mode enables SeBackupPrivilege and SeSecurityPrivilege | Scan errors; R13 cannot evaluate |
| Share ACLs, audit policy, Security log | Windows | Administrators | Recorded as errors |

## Known limits

- Effective access is a model, validated against the OS (the Linux kernel here; Windows Authz in the Windows CI job). It does not evaluate SELinux or AppArmor (results are labelled DAC only when either is enforcing), Windows claims or Dynamic Access Control, or process capabilities.
- History depends on auditing. VERA reports what was never recorded as a gap, not as "nothing happened".
- Domain group expansion on Windows uses local group membership; reading `tokenGroups` from Active Directory is on the Later list.
- Timestamps can be altered by anyone with write access; the Timeline labels them Approximate.
