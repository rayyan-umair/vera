<!--
  VERA - Documentation
  CASE-STUDY.md - Why VERA exists, how it was built, how it was proven, and what real machines taught it

  Author  : Rayyan Umair
  Updated : 2026-12-31 (VERA 0.4.1)
-->

# Case study: VERA

**Verified Entitlement Review & Assurance.** A read-only access-control auditor for Windows and Linux servers that answers *who can actually reach this data, and why*, and only calls a fix "verified" when a later scan proves it.

![The Ask page answering "can jhon write payroll" with the reasoning chain](screenshots/ask-light.png)
*Demo site, built from a real lab run. VERA corrects the typo, answers no, and shows why: the ACL mask removes write.*

---

## The problem

Every organisation that stores sensitive data on file servers has to answer the same audit question: **who can read and change this, and is that what we intended?** The usual answers are weak:

- **Permission dumps** (`icacls`, `getfacl`, export tools) list entries, not outcomes. Effective access on Windows depends on deny ordering, inheritance, group nesting, owner rights and share permissions together; on Linux on owner/group/other classes, ACL masks, the sticky bit and every parent folder. People read the list and guess.
- **Remediation is self-reported.** A ticket gets closed because someone said "done". Nothing checks that the permission actually changed.
- **Evidence is screenshots.** Auditors receive spreadsheets that cannot be traced to a scan or checked for tampering.

VERA was built to replace guessing with computed answers, self-reporting with proof, and screenshots with sealed evidence.

## What VERA does

| | |
| --- | --- |
| **Computes effective access** | Two access engines, one per platform, evaluate every right for every principal the way the operating system does, and print the reasoning chain: *John → Payroll-Access → Allow Modify (explicit on C:\Lab\Finance\Payroll)*. |
| **Finds what matters** | 23 rules (broad write, sensitive data readable by everyone, orphaned accounts, inheritance breaks, setuid and capabilities, sudo, SSH keys, hidden executables, missing auditing, and more), each rated by the data's classification and mapped to ISO 27001 and CIS controls. |
| **Proves fixes** | Only VERA can mark a finding Verified, and only from a later scan that re-read the target. A fix claimed but not made becomes *Verification failed*. A target that could not be read is never verified. |
| **Answers questions** | "can jhon write payroll", "who can become root", "what changed in /srv/hr": a fixed grammar with typo correction, answered from the scan in milliseconds, nothing sent anywhere. |
| **Seals evidence** | Scans become hashed, optionally signed bundles; reports become an evidence pack whose signature any auditor can verify. |
| **Stays read-only** | VERA prints the fix command and never runs it. It opens files only to read four bytes (to recognise executables). |

## How it works

```
collector  →  sealed bundle  →  SQLite store  →  rules + access engines  →  findings register  →  reports / evidence pack
(Win32 or      (SHA-256 per      (OS SQLite,       (pure C#, no OS calls,    (state machine:         (HTML, CSV, JSON,
 statx/xattr)   table, ECDSA)     no packages)      tested on any OS)          only VERA verifies)     signed SHA256SUMS)
```

- **14 projects, about 13,000 lines of C# on .NET 10**, one desktop app (Avalonia) for Windows and Linux, a command line, and a browser setup wizard.
- **No third-party packages in the audit path.** SQLite is called through the operating system's own library, descriptors are parsed in pure C#, and the only package dependency is the desktop UI. Nothing to patch in the part that produces evidence.
- **The engines make no OS calls**, so the Windows access engine is tested on Linux and the other way round, from recorded scans and fixtures.

## How it was proven

Unit tests check what the author expected. VERA's main tests check against something the author does not control: the operating system itself.

- **Kernel oracle (Linux).** Random trees of modes, owners, POSIX ACLs, masks and sticky bits are built on disk, collected by the real collector, evaluated by VERA, and compared with `access(2)` run as real accounts: **11,112 checks, 0 disagreements**. It found a rule the textbook algorithm misses: with an empty ACL mask, Linux ignores the ACL and checks the mode bits.
- **Authz oracle (Windows).** Random security descriptors are evaluated by VERA and by Windows' own `AuthzAccessCheck`: **2,500 descriptors, 0 disagreements**. It found that generic rights on an ACE that applies to the object grant nothing (Windows maps them only on inheritance).
- **Two labs, exact results.** Scripts seed one problem per rule plus negative controls on a disposable VM. The tests require *exactly* the seeded findings: nothing missing, nothing extra.
- **123 automated tests**, run on Linux and Windows in CI, plus the full end-to-end lab on real virtual machines.
- **The desktop app tests itself.** `VERA scan.db --self-test` opens every page and asks every example question, on both platforms, in CI and on the VMs.

## What real machines taught it

The most valuable phase was running VERA on a real Windows Server 2025 VM and a real Ubuntu 24.04 VM after every test had passed. Each problem below was invisible to the test suite and found within minutes on real hardware. Each one now has a test so it cannot return.

| Found on the real machine | Cause | Fix and lesson |
| --- | --- | --- |
| The Windows scan never finished | `WIN32_FIND_DATA` declared its timestamps as 8-byte `long`s; .NET aligned them with padding Windows does not have, so every later field was read 4 bytes late. File names lost two letters, `..` came back empty, and the walk re-entered the same folder forever. | Native packing, plus tests that check every interop struct's offsets byte by byte, on every OS. *Interop layouts must be tested, not trusted.* |
| Backup mode only half worked | The same alignment fault in `TOKEN_PRIVILEGES`, and folder listing with calls that ignore backup rights. | Backup-semantics handles for descriptors and listing; the lab now has a folder only SYSTEM owns, so the VM run proves it. |
| Three findings marked *Verified* with nothing fixed | The lab classified folders after the first scan; re-analysing the same scan made findings disappear, and "gone" was read as "fixed". | A finding that disappears on re-analysis of the same scan is closed as *no longer applies, not a fix*. *The product's core promise needed a test of its own.* |
| The desktop app opened as the command line | The build copied `vera.exe` beside `VERA.exe`; Windows file names ignore case. | The CLI ships in `cli\`; the build refuses to finish if the app is the CLI; a test checks the scripts. |
| "hidden files", a question VERA itself suggested, was not understood | The question map named query ids the library did not have. | A test that every question VERA suggests is understood, and that every mapped query exists. |
| A user could hang a nightly root scan | `authorized_keys` was read with a call that follows links and blocks on a named pipe. | Regular files only, no link following, non-blocking, size-capped; tested with a pipe and a link. |
| Separate disks were never scanned | "Stay on one file system" skipped a separate `/home` or `/srv`, and every btrfs subvolume. | Local disk file systems are entered; network, snap, container and pseudo mounts are not. |
| A root scan's database was readable by every user | Files were created with the default umask. | Everything VERA writes is owner-only from creation; the scheduled service is sandboxed by systemd. |
| A folder nobody audited counted as audited | The VM had been rebooted since an earlier run, so the audit service had compiled that run's rule into a file. The rule was not loaded, but VERA believed the file. | VERA asks the kernel which rules are in force and reads the files only when it cannot. *A configuration file says what was intended, not what is true.* |

Sixteen rounds of fixes came out of this phase. The pattern was consistent: the logic was right, and the seams were wrong: where managed code meets native memory, where scripts meet file systems, and where a status word meets the promise behind it.

## The final review: attacking the word "Verified"

With everything passing on both machines, the last step was to reread the whole codebase with one question: **how could VERA say "Verified" when nothing was fixed?** There were still ways, and version 0.4.1 closes them:

- **Importing an old scan** could verify a finding or reopen one. Old scans are now kept for history and change nothing.
- **Changing the policy instead of the system** (a new baseline entry, a lower classification) made findings vanish. They are now closed as *not a fix*, which VERA works out by running the rules again without the exceptions.
- **Moving a sudo rule to another line** looked like one problem fixed and another found. The finding now follows the rule.
- **Data that could not be read completely** (a listing that stopped early, a domain controller that did not answer) could look like something removed. It is now recorded as unreadable, and nothing that depends on it is verified.

The same review found that an evidence pack with its signature stripped still passed a check against a trusted key, and that domain groups were reported as individual people. Each fix in the engines and the command line has a regression test.

## Results

On the Windows Server 2025 lab, one command seeds the lab, scans, classifies, analyses, applies the fixes, re-scans and seals the evidence in about five seconds:

- **21 findings** on the first pass, exactly the seeded set.
- **9 Verified**, exactly the nine fixes applied.
- **3 closed as "no longer applies, not a fix"** after classification, instead of falsely verified.
- **Evidence pack intact**, signed and verified against the given key.

On the Ubuntu 24.04 lab demo (two hosts in one register): **48 findings, 17 verified fixes, 2 claimed fixes refused** because the condition was still there, **1 time-limited risk acceptance**, evidence intact. On the build machine, a full root file system (about 320,000 objects) is collected and analysed in under six seconds.

![Dashboard](screenshots/dashboard-light.png)
*Demo site dashboard: exposure, remediation and assurance from one register.*

## Limits, stated plainly

- **Active Directory.** VERA reads local users and groups and resolves domain accounts that appear in permissions, but does not yet expand membership of domain groups. On domain-joined file servers, effective access through AD groups can be incomplete, and VERA says so in the answer.
- **Packaging.** Self-contained builds for Windows and Linux; no installer or code signing, so Windows shows a SmartScreen warning.
- **Tested platforms.** Windows Server 2025 and Ubuntu 24.04 end to end. Windows 10/11 and Red Hat/Fedora share the same code paths but have not been run.

## Stack

C# on .NET 10 · Avalonia (desktop, Windows and Linux) · Win32 and libc through P/Invoke · SQLite through the OS library · ECDSA P-256 signatures · GitHub Actions (CI on Linux and Windows, tagged releases with build provenance) · IBM Plex type.

---

**Author:** Rayyan Umair · [rayyanxumair@gmail.com](mailto:rayyanxumair@gmail.com) · [github.com/rayyan-umair/vera](https://github.com/rayyan-umair/vera)
