# Changelog

All notable changes to VERA. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.1] - 2026-12-30

A full review of every part after 0.4.0, with a test for each engine and command-line fix. Databases from 0.4.0 open as they are.

### Fixed: when a finding may be called Verified
- Analysing the scan from before a fix no longer marks the fix as failed. The finding stays Remediated and VERA says a new scan is needed.
- Importing or analysing an older scan never changes findings. It is kept for history and comparison.
- A finding that disappears because of a new baseline entry, a policy setting or a lower classification is closed as "not a fix", also in a later scan.
- Moving a sudo rule to another line keeps its finding instead of verifying it and raising a new one.
- Folder listings that stop early, unreadable accounts, groups, shares, audit policy or `authorized_keys`, and names a domain controller did not answer for are recorded as errors, and nothing that depends on them is verified.
- Each scan keeps its own view of the host (audit rules, PATH). Importing an old bundle used to overwrite it for newer scans.
- Asking for access to be removed again reopens the review finding.

### Fixed: Windows
- Domain groups were reported as individual people. They are now groups, appear in access reviews, and count when they are administrators; answers about domain accounts say that domain membership was not read.
- Broad, individual, orphaned and deny entries that a scanned folder inherits from above it are reported on that folder.
- Excluding `C:\Lab` no longer excludes `C:\Lab2`; exclusions accept `*`, `**` and `?`. Overlapping roots are recorded once.
- Files kept in the cloud are not downloaded by a scan. Hidden streams on folders are found.
- The machine-wide data folder is limited to Administrators and SYSTEM.
- Logon events name the account that logged on; failed logons are included; one odd record no longer loses the whole log.

### Fixed: Linux
- Scans run by the systemd timer saw `/usr` as read-only and answered access questions accordingly.
- Files are matched to their packages on Red Hat, Fedora and SUSE; the query was refused by rpm.
- sudoers: aliases work across files and inside each other, tags apply per command, and `Defaults !authenticate` counts.
- Audit rules count only when the kernel has them loaded. A rule left in a file but not in force made a folder look audited.
- Very large ACLs are read whole; audit rules that say `never` are not counted as auditing; log lines without a year use local time and the right year; OpenSSH 9.8 and later logins are recognised.

### Fixed: evidence, command line and storage
- `vera verify --key` fails when the signature was removed, and when a file was added to a sealed pack.
- `vera keygen` does not overwrite a key without `--force`. Keys and secrets are never readable by others, not even while being written.
- Unknown commands and options are errors with a suggestion; a mistyped `--exclude` used to be ignored. Flags no longer swallow the word after them. Mistyped review decisions, levels and dates are refused.
- File names with terminal control codes are shown spelled out; CSV exports cannot start a formula.
- The app and a scheduled scan can use the database at the same time and cannot overwrite each other's findings.
- `vera remote` handles spaces and quotes in paths. From Windows it uses the Linux program from the same release (`--collector`).
- Evidence packs hold the bundles of the scans they report on, not every bundle ever made.
- AI explanations: paths with spaces and account names without their computer name are replaced before anything is sent.

### Desktop app
- Scanning, importing and building reports run in the background, use the folders and signing key chosen in setup, and say what changed.
- Hidden files were invisible in the Explorer; they are dimmed. Hosts, Access and Explorer scroll. Findings follow the chosen host and read in plain words.
- `VERA scan.db --self-test` opens every page and reports through its exit code. CI runs it on Windows and Linux.
- Releases include the desktop app for Linux.

## [0.4.0] - 2026-12-30

Tested end to end on Windows Server 2025 and Ubuntu 24.04 (both labs, the desktop app on both). What that testing found is in [docs/CASE-STUDY.md](docs/CASE-STUDY.md).

### Added
- `docs/CASE-STUDY.md`: why VERA exists, how it was proven, and what real machines found that the tests did not.
- `vera ask`: plain-language questions about access, changes, findings, root access and hidden files, answered by the engines with the reasoning shown. Interactive mode keeps the scan loaded.
- Desktop app: question bar (Ctrl+K), light and dark themes, page transitions.
- Demo site with dashboard, heat map, findings register, query view and evidence pack.
- `VERA_PROFILE=1` prints the time and memory of each stage.
- Setup wizard (`vera setup`, or the gear button in the desktop app): eleven steps that collect organisation details, storage, scan scope and remote servers, classified folders and their owners, access policy, AI provider, integrations, evidence signing and a schedule, then apply them in one go. It runs in the browser on this computer, served on the loopback address with a one-time token.
- Unattended setup: `vera setup --apply FILE` uses an exported setup file, for scripted or fleet installs. `vera setup --show` and `--export`.
- Settings file (machine-wide or per user) that every command, the desktop app and the scheduled run read. Command-line options still win.
- Secret store for API keys and passwords: Windows DPAPI with an Administrators/SYSTEM-only file, or an owner-only file on Linux. `VERA_SECRET_*` variables override it.
- Integrations: Slack, Microsoft Teams (Workflows), email (SMTP with STARTTLS), signed webhooks, Splunk HEC, syslog (UDP, TCP, TLS) for SIEMs, and tickets in Jira and ServiceNow. Each can be tested from setup or with `vera notify --test`.
- AI providers: Anthropic, OpenAI, Azure OpenAI and self-hosted OpenAI-compatible servers, with a connection test. `vera explain F-0001` and `vera explain --use summary`.
- Scheduled scans: Task Scheduler (as SYSTEM) on Windows, a systemd timer or cron on Linux, running `vera run-scheduled` with a dated log.
- Windows administrator groups in policy can be given by name, not only by SID.
- README in the house style, with screenshots of the demo; status, measurements and limits moved to `docs/STATUS.md`.
- `.editorconfig`, enforced in CI, and a contributing guide.
- Dependabot groups all Avalonia packages into one pull request and all GitHub Actions into another, and leaves Avalonia major versions to a deliberate upgrade.
- GitHub workflows for CI and releases, Dependabot, security policy.

### Changed
- Runs on .NET 10 (LTS, supported to November 2028). .NET 8 reached end of support on 10 November 2026.
- A full `vera scan` is about 3.7 times faster (21.3 s to 5.8 s on about 320,000 files) and the file walk allocates about 17 times less memory.
- Reports, demo and desktop app use the minimal design: IBM Plex, black, grey and one blue; red and amber only for warnings.

### Fixed
- The test that scans as an ordinary user always deletes its world-writable copy in `/tmp`, also when it is skipped or fails; the Linux lab test ignores leftovers from interrupted runs (`/tmp/vera-tests-*`).
- The Linux lab tests skip without root (like the kernel oracle): `build.sh` runs the tests as the signed-in user, who cannot read the lab's root-only folders, so the build stopped on a failure that only meant "not root". When the lab is in its fixed state (after `run-demo.sh`), the failure says to seed it again.
- Desktop app, dark mode: primary buttons ("Open setup", "Ask") had white text on a light grey button; the text now takes the theme's paper colour.
- Desktop app on Linux without a screen (over SSH): a plain message pointing to the command-line program, instead of an X11 crash.
- **Linux: a named pipe or symlink called `authorized_keys` could hang or redirect a root scan.** SSH key files are in users' own home folders; they were read with a call that follows links and blocks on a pipe. VERA now reads only regular files, without following links, non-blocking and capped at 1 MB, and reports anything else. Tested.
- **Linux: separate disks were skipped.** "One file system" left a separate `/home`, `/srv` or `/data` partition (and every btrfs subvolume, as on Fedora) recorded but never scanned. Mount points on local disk file systems are now entered; network shares, snaps, container overlays, pseudo file systems and tmpfs other than the temp folders are recorded, not entered. Tested.
- Linux: files VERA creates (databases, bundles, evidence, signing keys) are owner-only from the moment they exist (umask 077); before, a root scan's database was readable by every account, and a new signing key was briefly world-readable.
- Linux: the scheduled-scan service is sandboxed (`NoNewPrivileges`, `ProtectSystem`, kernel settings and modules protected, `UMask=0077`) without hiding what the scan must see; checked with `systemd-analyze verify`.
- Linux: `lastlog` is read only at the known accounts' records; with directory UIDs in the hundreds of millions the sparse file made VERA read gigabytes of zeros.
- Linux: commands VERA runs (`rpm`, `auditctl`, `journalctl`) are stopped after 60 seconds; the old timeout never applied because output was read to the end first.
- Linux on ARM64: `O_NOFOLLOW` has a different value there (0x8000); VERA picks it by processor.
- The Linux lab test and `run-demo.sh` leave out the home folder of whoever ran sudo (the clone and its build output); `run-demo.sh` hands its output to that user so the desktop app can open it.
- `build/build.sh --app` publishes the Linux desktop app with the CLI in `cli/`.
- Desktop app, Findings: the ID, rule and rating of each row had no column and were drawn on top of each other; the rating is now coloured like the rest of the app, and the plan/remediate/close controls wrap in a narrow window.
- Desktop app, Ask: the verdict was shown twice ("YES  Yes. John can…").
- A right nothing grants is explained by what the account does have: "The most John gets here is Modify, through Payroll-Access. That does not include changing permissions…", instead of "No ACE grants this right".
- The Linux lab test ignores leftover `/tmp/vera-oracle-*` folders from an interrupted test run.
- **Desktop app: Ask VERA closed the app.** Its buttons used binding casts (`$parent[…].((vm:AskVm)DataContext)`) that only compiled bindings support; the app uses reflection bindings. The casts are gone. Every button, page load and host switch now reports errors under the page title and in `%LOCALAPPDATA%\VERA\vera-app.log` instead of closing the window, and start-up failures are logged too.
- Desktop app: "Fixes verified" counted closed findings (12 in the lab instead of 9) and every host instead of the selected one. The app opens maximised on screens smaller than its default size, the header no longer clips on narrow windows, and it says so when settings are switched off by `VERA_SETTINGS=none`.
- **Verified means verified, everywhere.** The register now answers "open" and "was verified" once (`FindingRegister.IsOpen`, `WasVerified`): a finding closed by a person after VERA verified it counts as a fix; one VERA closed as no longer applying does not. The dashboard, executive summary, `vera findings`, Ask and notifications all use it; accepted risks no longer count as open in some places and not others.
- **Ask: discovery questions matched no query.** The phrase map named query ids the library does not have (`hidden-anywhere`, `ads`, `file-capabilities`, `no-owner`, …), so "hidden files", one of VERA's own suggested questions, was not understood. The map now uses the library's ids, picks the right one per platform, and a test fails if they drift apart (including the demo's copy in `ask.js`).
- Ask: "why can john write payroll", the follow-up VERA itself offers, and "how can" / "how come" are read as the access question. A test checks that every example and follow-up VERA suggests is understood.
- **Backup mode reads folders that shut Administrators out.** It enabled SeBackupPrivilege but listed folders and read permissions with calls that ignore it. When those are refused, VERA now opens the object with backup semantics, reads its descriptor through the handle and lists the folder with `GetFileInformationByHandleEx` (records parsed at documented offsets, tested). The lab's `C:\Lab\Locked` is now owned by SYSTEM, so the VM run tests this.
- `AuditQuerySystemPolicy` returns a one-byte BOOLEAN; it was read as a four-byte BOOL.
- `vera remote` refuses a host that could be read as an ssh option, and passes `--` to ssh and scp.
- The register reads rows in the order they were written (`ORDER BY rowid`); "latest instance" depended on it without saying so.
- `run-lab.ps1` passes `--settings none` to each command instead of leaving `VERA_SETTINGS=none` set in the PowerShell window, which switched settings off for the desktop app started afterwards.
- CI runs once per pull request (not again on the merge push) and skips documentation-only changes; job timeouts are 20 minutes; the desktop app's code style is checked on Windows.
- **The Windows desktop app was replaced by the command-line program.** The build copied `vera.exe` beside `VERA.exe`, and Windows file names ignore case, so the app became the CLI (it printed the help text). The CLI now travels in `cli\vera.exe`, where the app already looks for it; `build.ps1` stops if `VERA.exe` is ever the CLI, and a test checks the build script and release workflow.
- `run-lab.ps1` decodes VERA's piped output as UTF-8, so ✓ no longer shows as √.
- **A finding is never Verified by re-analysing the same scan.** The lab scans (and analyses) before folders are classified, then classifies and analyses that scan again; three R10 findings that no longer applied were marked Verified although nothing had changed. VERA now closes such a finding with a note saying it no longer applies and is not a fix; Verified still needs a later scan that re-read the target.
- R02 rates a broad read by the most sensitive data it opens. Set on an untagged parent, it was reported as "Unclassified data in C:\Lab" and scored too low; it now names the data class and the sensitive folders it reaches.
- R08 and R10 skip Windows' compatibility junctions (hidden, system reparse points such as `My Music`), whose deny entry and inheritance break are Windows' own. The same entries on an ordinary folder are still reported.
- Colours and symbols in the Windows console: VERA turns on VT processing and UTF-8 output, so Windows PowerShell 5.1 shows colour instead of `←[38;2;…m` and ✓ instead of √.
- Windows lab, from the first real run: `C:\Lab` no longer copies the permissions of `C:\`, which let every user create files throughout the lab and read the Confidential folders; the lab scans only `C:\Users\Public\Libraries`, not Windows' own Public folders; `fix-lab.ps1` keeps auditing when it edits permissions (VERA's re-scan caught that it erased HR's auditing).
- Windows scans no longer loop forever. `WIN32_FIND_DATA` declared its timestamps as 8-byte values, which .NET aligns with padding Windows does not have, so every later field was read 4 bytes late: names lost their first two letters, `.` and `..` came back empty, and the walk pushed a folder back onto itself. The struct now uses the native packing, the walk skips empty names and never re-enters the folder it is listing, and tests check the struct offsets on every OS.
- Backup mode works on Windows. `TOKEN_PRIVILEGES` had the same alignment fault, so SeBackupPrivilege and SeSecurityPrivilege were never enabled; locked folders and audit settings (SACLs) are now read as designed.
- The Windows lab can be seeded again on the same VM. A second run used to stop at `C:\Lab already exists`: the earlier run's `C:\Lab\Locked` (SYSTEM only), John-owned Budget and deny entries blocked the silent delete. `seed-lab.ps1` and `reset-lab.ps1` now share one cleanup that takes ownership, resets the ACLs and deletes, and stops with a clear message if anything is left.
- `run-lab.ps1` shows VERA's output as it arrives, writes each transcript as it goes, and prints how long each step took.
- Windows lab, found on the first real Windows Server run: standalone Windows cannot put a local group inside another local group (`0xC000017B`), so people now join Payroll-Access and Administrators directly. The simulated lab in `src/Vera.Lab` matches, so tests can no longer assume something Windows refuses.
- Windows lab: auditing on the Budget folder is set before its owner changes (Set-Acl cannot write another account as owner); the hidden data stream is written with PowerShell's stream support instead of an invalid `file:stream` path.
- `run-lab.ps1` judges each VERA command by its exit code, so a warning on stderr no longer stops the lab under Windows PowerShell.
- PowerShell scripts are saved as UTF-8 with a byte-order mark, so Windows PowerShell 5.1 shows ■ ✓ → correctly.
- The desktop app's fonts are now part of the repository (IBM Plex, OFL 1.1, licence included), so building needs nothing from the network. The old download script failed on Windows PowerShell 5.1 and reported success anyway. `build/update-fonts.py` refreshes them from IBM's npm packages, reproducibly.
- SSH key findings (R18) now respect baselines, like the other rules.
- On GitHub's runner, the Linux lab tests load `lab/linux/baseline.github-runner.json`: the runner image's own setup (a world-writable `/usr/local/bin` and the tools in it, password-less sudo for its accounts, default ACLs under `/home` and `/opt`, SSH keys of the image's own accounts) is accepted, as an organisation would baseline a build server. A test checks it hides none of the lab's seeded problems.
- Linux lab tests scan only the folders the lab seeds. Whole `/opt` and `/usr/local` hold millions of files on a GitHub runner, which made CI take many minutes.
- Desktop app: the theme styled a DataGrid control the app does not use or reference, which stopped the build on Windows.
- Windows access: GENERIC_* bits on an ACE that applies to the object no longer grant anything, matching Windows (which maps them only on inheritance). Found by the Authz oracle on Windows CI.
- The SSH key fingerprint test is skipped on Windows, where it cannot call ssh-keygen through bash.
- Demo: long account names and long readiness details no longer wrap a few letters per line.
- The VERA mark and app icon were still in the old green; they now use the brand blue, and the mark adapts to dark mode.
- Path questions never fall back to the root folder.

### Security
- Desktop app: Tmds.DBus.Protocol pinned to 0.21.3 (CVE-2026-39959, GHSA-xrw6-gwf8-vvr9). It came in through Avalonia at 0.20.0 and is used only on Linux desktops.

## [0.3.0] - 2026-12-11

### Added
- First complete build: Linux and Windows collectors, POSIX and Windows access engines, 23 rules, findings lifecycle with re-scan verification, signed scan bundles and evidence packs, Linux and Windows labs.

[Unreleased]: https://github.com/rayyan-umair/vera/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/rayyan-umair/vera/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/rayyan-umair/vera/releases/tag/v0.4.0
