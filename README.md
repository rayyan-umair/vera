<!--
  VERA - Documentation
  README.md - Project overview

  Author  : Rayyan Umair
  Date    : 2026-12-11
  Purpose : What VERA is, how it is built, and how to run it.
  Updated : 2026-12-30 - Tested end to end on Windows Server 2025 and Ubuntu 24.04; case study.
  Updated : 2026-12-14 - Personal repository; screenshots of the demo; status moved to docs/STATUS.md.
  Updated : 2026-12-13 - The setup wizard; integrations; AI providers; .NET 10.
  Contact : rayyanxumair@gmail.com
  GitHub  : github.com/rayyan-umair/vera
-->

<img src="docs/brand/vera-mark.svg" width="72" alt="VERA logo: a record with its corner open and a tick leaving through it">

# VERA

**Verified Entitlement Review & Assurance. Who has access, why, and proof that each fix worked.**

VERA is a read-only access audit tool for **Windows and Linux**. It reads the permissions on folders, files and shares, works out who can actually reach what and explains why, and finds the hidden and risky items an attacker would look for first.

Each problem is rated against ISO 27001 and CIS controls and tracked through remediation. It is marked **Verified** only when a fresh scan re-reads the target and the condition is gone. Marking a ticket closed is not proof; the next scan is.

The result is the evidence an auditor asks for, sealed so that anyone can check it was not changed afterwards.

```
$ vera ask can jhon write payroll
Understood: Can john create files in /srv/finance/payroll?  ("jhon" → john)
No. john cannot create files in /srv/finance/payroll.
  ✓ Read   ✗ Write   ✓ Execute   ✗ Delete   ✗ ChangePermissions   ✗ TakeOwnership
  john → supplementary group finance → entry group:finance:rwx → masked to r-x
```

---

## What it does

| Area | What you get |
| --- | --- |
| **Effective access** | Two access engines, one for Windows (descriptors, inheritance, deny entries, share and NTFS together) and one for Linux (modes, POSIX ACLs and masks, sticky bits, capabilities, sudo, SSH keys). Every answer comes with its *why-chain*: the account, the groups, the entry that decided it. The Linux engine has been checked against the kernel itself 11,112 times with no disagreement. |
| **Collectors** | Linux: `statx`, POSIX ACLs, extended attributes, capabilities, users and groups, shadow, sudoers, SSH keys, mounts, Samba and NFS shares, packages. Windows: security descriptors and audit settings (SACLs) in backup mode, alternate data streams, shares, local users and groups, audit policy. Remote Linux hosts are scanned over SSH with nothing installed. |
| **Findings** | 23 rules, from world-writable folders and readable restricted data to hidden executables, second root accounts, unsafe SSH keys and inadequate auditing. Each is scored as impact (the data's classification) × likelihood, raised once at its cause, and mapped to ISO 27001:2022 and CIS v8 controls. |
| **Verification** | A lifecycle where only VERA sets *Verified*, *Verification failed* or *Reopened*. People plan fixes, mark them done, accept a risk with an expiry, or record an access review. The next scan decides. Unreadable never counts as fixed. |
| **Ask** | Plain-language questions (*can john write payroll*, *who can become root*, *what changed in /srv/hr*, *hidden files in /tmp*), typo-tolerant, answered by the engines with the reasoning shown. No AI model and no network call. |
| **Discovery** | Saved hunts for hidden, set-uid, capability-bearing and out-of-place files, each shown next to the shell command it replaces. |
| **Timeline** | auditd, journald, the auth log, login history and the Windows Security log, merged with what changed between scans. It also reports what was never recorded, so a gap in logging isn't mistaken for "nothing happened". |
| **Evidence** | Scan bundles hashed and signed (ECDSA P-256) at collection. Evidence packs hold the reports, the original bundles and a `SHA256SUMS`. A checksum file and one public key are enough to verify a pack, without VERA. |
| **Setup wizard** | Eleven steps in the browser: organisation, storage, what to scan, sensitive folders and their owners, access policy, AI, integrations, signing and a schedule. Each field is checked as you type, connections are tested live, and nothing changes until **Apply**. The answers export as a file for unattended setup on other machines. |
| **Integrations** | Slack, Microsoft Teams, email, signed webhooks, Splunk HEC, syslog (UDP, TCP or TLS) for any SIEM, and tickets in Jira and ServiceNow, routed by rating. Through the machine's proxy or one you name. |
| **AI** | Anthropic, OpenAI, Azure OpenAI or a self-hosted OpenAI-compatible model (Ollama, LM Studio, vLLM, LiteLLM). Off by default, and it only explains: names, hosts, paths, SIDs and addresses are replaced by placeholders before anything leaves the machine. |
| **Interfaces** | The `vera` command line, a desktop app for Windows and Linux (Avalonia) with a question bar on Ctrl+K, and a self-contained demo site built from a real lab run. |

---

## The interface

The design language is a printed audit report, not a dashboard toy.

- **Black, grey and one blue.** Red and amber appear only when something needs attention: a critical or high finding, a fix a re-scan rejected, a failed readiness check. If a screen is mostly colour, something is wrong with the screen.
- **Report structure.** Numbered executive points, figures with captions, and tables you could hand to an auditor as they are. Light and dark themes share one layout.
- **Type.** IBM Plex Sans for everything, with tabular figures; IBM Plex Mono only for paths, permissions, SIDs, hashes and commands.
- **Reasoning on screen.** Every yes or no shows the chain that produced it, and every fix shows the exact command, which VERA prints for a person to run but never runs itself.

![Access risk overview: executive summary, key figures, the impact-by-likelihood matrix and remediation by host](docs/screenshots/dashboard-light.png)

![The findings register in the dark theme, with a finding's evidence, controls and fix command](docs/screenshots/findings-dark.png)

| | |
| --- | --- |
| ![A plain-language question with a typo, answered with the access chain and related findings](docs/screenshots/ask-light.png) | ![Effective access for one account and everyone who can get into a restricted folder](docs/screenshots/access-light.png) |
| ![The activity timeline and the host's audit readiness](docs/screenshots/timeline-dark.png) | ![The setup wizard testing the AI provider](docs/screenshots/setup-ai-dark.png) |

![The setup wizard adding a Jira integration](docs/screenshots/setup-integrations-light.png)

Try the demo with no install at all: serve `demo/site/` and open `index.html`, or open `demo/site/setup.html` for the setup wizard.

```bash
cd demo/site && python3 -m http.server 8080      # then http://localhost:8080
```

The demo is the real output of a two-pass run on a Linux lab VM (`lab/run-demo.sh`), with a Windows lab joined as a fixture. Its question parser is a port of VERA's, checked against the original. In the setup wizard demo, answers are simulated and nothing is saved.

---

## Architecture at a glance

```
 Linux host ── vera collect ──┐                      ┌── Discovery (saved hunts, shell equivalents)
                              ├─ .vbundle (hashed, ──┤
 Windows host ── vera collect ┘   signed)    │       ├── Effective access (two engines) + why-chains
                                             ▼       │
                                SQLite (vera.db) ────┼── 23 rules → scores → findings register → lifecycle
                                                     ├── Timeline (auditd, journald, auth, wtmp, Security log, diffs)
                                                     ├── Reports + sealed evidence pack
 settings.json + secret store ── vera setup          └── Notifications and tickets (Slack … ServiceNow), AI explanations
```

- **Collectors gather, the engine decides, the AI only explains.** Only the collectors are platform-specific. The engine is pure C# with no operating-system calls, so it is tested anywhere.
- **Read-only.** The Linux collector reads metadata and opens a file only to read its first 4 bytes (to recognise executables), with `O_NOATIME`. The Windows collector asks only for read-control and system-security access. Neither writes anything but its bundle.
- **No package dependencies** outside the desktop app. Everything else builds offline from the .NET 10 SDK; SQLite comes from the operating system.

More: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Running it

**Requirements:** the .NET 10 SDK (pinned by `global.json`). The desktop app also needs nuget.org for its UI framework. Scanning a whole system needs root on Linux and Administrator on Windows.

```bash
# 1. Build, test and publish
build/build.sh                      # Linux   → out/vera-linux-x64/vera
.\build\build.ps1                   # Windows → out\vera-win-x64\vera.exe and the desktop app

# 2. Set it up: organisation, what to scan, data owners, AI, integrations, schedule
sudo vera setup                     # opens the wizard in your browser (Windows: elevated PowerShell)

# 3. Scan, then work the findings
sudo vera scan                      # collect + import + analyse, with the folders chosen in setup
vera findings
vera finding F-0001
vera ask who can read board
vera access --account john --path /srv/finance/payroll
vera report --out evidence          # signed with the key setup created
```

A remote Linux host, with nothing installed on it:

```bash
vera remote --host auditor@server --sudo --root /srv --out server.vbundle
vera import server.vbundle
```

From Windows, extract the `vera-linux-x64` download next to VERA (or name its `vera` file with `--collector`): that is the program copied to the server.

The collector is copied to a private temporary folder, run, and deleted; only the bundle comes back. Setup can list such servers, so the scheduled scan collects them too.

On Windows, open `out\vera-app-win-x64\VERA.exe` for the desktop app. On first run it offers the setup wizard. The command-line program it uses for scheduled scans is beside it in `cli\vera.exe`.

### Tests

```bash
dotnet run --project tests/Vera.Tests -c Release              # all
dotnet run --project tests/Vera.Tests -c Release -- Setup      # names containing "Setup"
```

The full Linux suite needs root and a seeded lab VM (`sudo bash lab/linux/seed-lab.sh`). Run it only on a disposable machine: it creates users and deliberately weak permissions. Integration tests use throwaway servers on `127.0.0.1` and never contact a real service.

`lab/run-demo.sh` runs the whole story end to end:
1. Seed one problem per rule, plus negative controls.
2. Scan, classify and analyse.
3. Generate real audited activity.
4. Plan fixes, accept one risk and record an access review.
5. Fix most problems, and claim one fix that was never made.
6. Scan again: VERA verifies the real fixes and rejects the fake one.
7. Seal and verify the evidence pack.

On Windows, `lab\windows\run-lab.ps1` does the same.

CI (`.github/workflows/ci.yml`) runs on every push and pull request:
- **Linux:** code style, the full suite including the kernel cross-check, and the Linux lab.
- **Windows:** build, tests, and the desktop app.

### Releases

A tag `vX.Y.Z` builds self-contained programs for Linux and Windows (the CLI, and the desktop app with the CLI inside), writes `SHA256SUMS`, and signs it when a `RELEASE_SIGNING_KEY` secret is set. It then publishes a release page with the notes from `CHANGELOG.md`.

A hyphenated tag such as `v0.5.0-rc.1` is published as a pre-release. The workflow refuses a tag that doesn't match the version in `Directory.Build.props`, or that has no section in the changelog.

---

## Documentation

| Document | Covers |
| --- | --- |
| [CASE-STUDY.md](docs/CASE-STUDY.md) | Why VERA exists, how it was proven, and what testing on real machines found |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Projects, data flow, storage, the bundle format |
| [RULES.md](docs/RULES.md) | The 23 rules, their scoring and the controls they map to |
| [SETUP.md](docs/SETUP.md) | The setup wizard, settings and secrets, integrations, AI, unattended setup, schedules |
| [LAB.md](docs/LAB.md) | The Linux and Windows labs and what each seeded problem proves |
| [STATUS.md](docs/STATUS.md) | What has run where, measured performance, minimum rights, known limits |
| [DECISIONS.md](docs/DECISIONS.md) | Design decisions and the reasons for them |
| [BRAND.md](docs/BRAND.md) | Mark, type and colour |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability; verifying a download |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Ground rules, workflow, style and tests |

---

## Licence

Proprietary. © 2026 Rayyan Umair. All rights reserved. See [LICENSE](LICENSE).

IBM Plex Sans, Sans Condensed and Mono are © IBM Corp., SIL OFL 1.1, and ship with the desktop app (`src/Vera.App/Assets/Fonts`, licence in `OFL.txt`). ISO 27001 control titles are paraphrased; buy the standard for the normative text.

*Rayyan Umair · rayyanxumair@gmail.com · github.com/rayyan-umair/vera*
