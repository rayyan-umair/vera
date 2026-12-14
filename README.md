<p align="left"><img src="docs/brand/vera-icon-256.png" width="72" alt="VERA mark: a record with its corner open and a tick leaving through it"></p>

# VERA · Verified Entitlement Review & Assurance

**Who has access, why, and can we prove it was fixed?**

VERA is a read-only access audit tool for **Windows and Linux**. It collects permissions on folders, files and shares, explains who can reach what and why, surfaces hidden and risky items, rates each problem against ISO 27001 controls, tracks it through remediation, and marks it **Verified** only when a re-scan re-reads the target and the condition is gone. Its output is the evidence an auditor asks for.

```
$ vera access --account john --path /srv/finance/payroll
john on /srv/finance/payroll (Linux)

  ✓ Read      Group entry group:finance:rwx grants read (r)
              john → supplementary group finance → entry group:finance:rwx → masked to r-x
  ✗ Write     Group entry group:finance:rwx would grant write and search (wx), but the mask r-x removes it; other is not consulted
```

Or just ask:

```
$ vera ask can jhon write payroll
Understood: Can john create files in /srv/finance/payroll?  (“jhon” → john)
No. john cannot create files in /srv/finance/payroll.
  ✓ Read   ✗ Write   ✓ Execute   ✗ Delete   ✗ ChangePermissions   ✗ TakeOwnership
```

## What is in this repository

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

- **68 tests pass**, 1 skipped (the Windows Authz test, which runs on Windows CI).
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

## Quick start

Requirements: the .NET 10 SDK (pinned by `global.json`). Everything except the desktop app builds **with no package sources at all**. SQLite comes from the operating system (`libsqlite3.so.0` on Linux, `winsqlite3.dll` on Windows 10 and later), and remote collection uses the system's OpenSSH client.

```bash
# build, test and publish the CLI (live Linux tests need root and a seeded lab VM:
#   sudo lab/linux/seed-lab.sh first; never on a machine you care about)
build/build.sh                      # Linux     → out/vera-linux-x64/vera
build/build.ps1                     # Windows   → out/vera-win-x64/vera.exe and the desktop app

# set it up: organisation, what to scan, data owners, AI, integrations, schedule
sudo vera setup                     # opens the setup wizard in your browser (Windows: elevated PowerShell)

# scan this machine, classify, analyse
sudo vera scan                      # collect + import + analyse, with the folders chosen in setup
vera classify --path /srv/finance/payroll --level Restricted
vera analyze
vera findings
vera finding F-0001
vera access --account john --path /srv/finance/payroll
vera discover --query hidden-in-temp
vera timeline --path /srv/hr
vera report --out evidence --sign vera-signing.pem
```

Remote Linux host, without installing anything there:

```bash
vera remote --host auditor@server --sudo --root /srv --out server.vbundle
vera import server.vbundle
```

The collector is copied to a private temporary folder, run, and deleted; only the bundle comes back.

## Setup

`vera setup` opens an eleven-step wizard in the browser on the same computer; the desktop app opens it from the gear button and on first run. Every field is named, explained and checked as you type, and nothing changes until **Apply** on the last step, which lists exactly what it will write. Connections to AI providers and integrations can be tested from the page.

| Step | Collects |
| --- | --- |
| Organisation | Name, department, who prepares reports, contact, time zone |
| Storage | Database, scan bundles and evidence folders, checked for room and rights |
| What to scan | Folders on this computer, exclusions, depth, the activity timeline, and other Linux servers over SSH |
| Data and owners | Classified folders (Public to Restricted) and their data owners; CSV import |
| Access policy | Administrator groups, expected admin count, dormant-account days, review interval, service accounts |
| AI assistant | Anthropic, OpenAI, Azure OpenAI or a self-hosted model; key; allowed uses; a live redaction preview |
| Integrations | Slack, Teams, email, webhook, Splunk HEC, syslog, Jira, ServiceNow; routing by rating; proxy |
| Reports | Name on reports, signing key (created if missing) |
| Schedule | Daily, weekly or monthly scans as SYSTEM or root, optional evidence pack |

The answers go to one settings file (`%ProgramData%\VERA\settings.json` or `/etc/vera/settings.json` when elevated, the user's profile otherwise). Keys and passwords go to a separate secret store: DPAPI-encrypted on Windows, owner-only on Linux. The page is served only on `127.0.0.1`, needs the one-time token in its address, and checks the `Host` header, so other machines and other web pages cannot reach it. On a server without a desktop, forward the port: `ssh -L 8765:127.0.0.1:8765 you@server`, then `sudo vera setup --port 8765 --no-browser`.

For many machines, set up one, press **Export setup file**, and apply it elsewhere: `vera setup --apply vera-setup.json --secret ai.apiKey=…` (or `VERA_SECRET_AI_APIKEY` in the environment). Details: [docs/SETUP.md](docs/SETUP.md).

## The demo, end to end

`lab/run-demo.sh` runs the whole story on a disposable Linux VM. It is the script that produced the demo page (`demo/site/`: serve the folder and open `index.html`) and the sample evidence pack:

1. `lab/linux/seed-lab.sh` seeds one problem per Linux rule, plus negative controls.
2. Pass 1: collect the whole root file system, import, classify, record an access review, analyse. The Windows lab joins as a fixture.
3. `lab/linux/activity.sh` generates real audited activity: sarah tries `chmod` in `/srv/hr` (the kernel refuses), edits a file, and contractor1 runs vim through sudo.
4. Owners plan fixes; one risk is accepted with an expiry date; the payroll owner removes oldtemp in an access review.
5. `lab/linux/fix-lab.sh` applies most fixes. One finding is marked remediated without being fixed.
6. Pass 2: VERA verifies the real fixes, fails the fake one, and verifies the access-review removal.
7. A signed evidence pack is written and verified.

## How it works

```
 Linux host ── vera collect ──┐                      ┌── Discovery (saved queries, shell equivalents)
                              ├─ .vbundle (hashed) ──┤
 Windows host ── vera collect ┘        │             ├── Effective access (two engines) + why-chains
                                       ▼             │
                                SQLite (vera.db) ────┼── 23 rules → scores → findings register → lifecycle
                                                     ├── Timeline (auditd, journald, auth, wtmp, Security log, diffs)
                                                     └── Reports + sealed evidence pack
```

- **Collectors gather, the engine decides, the AI only explains.** Collectors are the only platform-specific code. The engine is pure C# with no OS calls, so it is tested anywhere.
- **Read-only.** The Linux collector reads metadata through `statx` and `lgetxattr` on paths, and opens a file only to read its first 4 bytes (to recognise executables), with `O_NOATIME` when root. The Windows collector asks only for read-control and system-security access. Neither writes anything but its bundle.
- **Unreadable never means fixed.** A finding is Verified only when the re-scan re-read the target (or its parent, for removed objects) without errors.
- **Findings are raised at the cause.** One world-writable folder with 200 subfolders is one finding with 200 affected objects.

More: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/RULES.md](docs/RULES.md) · [docs/LAB.md](docs/LAB.md) · [docs/BRAND.md](docs/BRAND.md) · [docs/DECISIONS.md](docs/DECISIONS.md)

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

## License

Proprietary. All rights reserved; see [LICENSE](LICENSE). Fonts (IBM Plex Sans, IBM Plex Mono) are SIL OFL 1.1 and are fetched by `build/fetch-fonts.ps1` or `build/fetch-fonts.sh`.
