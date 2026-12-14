# Decisions and departures from the plan

| Plan said | VERA does | Why |
| --- | --- | --- |
| Microsoft.Data.Sqlite with Dapper | A small P/Invoke binding to the OS SQLite (`libsqlite3.so.0`, `winsqlite3.dll`) and a reflection mapper | No third-party packages in the audit path; works offline; nothing to patch |
| xUnit with FsCheck | A dependency-free test runner with seeded property tests | Same reason; the oracles (kernel, Authz) are the real property tests |
| SSH.NET | The system's OpenSSH client (`ssh`, `scp`) | Uses the operator's own keys and config; no credential handling in VERA |
| QuestPDF | Print-ready HTML reports (print to PDF from any browser) | QuestPDF is a package; the HTML is the single source and prints cleanly |
| Ed25519 signatures | ECDSA P-256 | Ed25519 is not in the .NET base library; P-256 is, and is as fit for sealing |
| System.Security.AccessControl for descriptors | A pure C# SDDL and binary descriptor parser | .NET's classes throw on Linux; the pure parser lets the Windows engine be tested on Linux CI |
| Not specified | Empty ACL mask → mode bits | Found by the kernel oracle: this is what Linux does |
| Removed object → stays Remediated | Removed object → Verified, but only when its parent folder was read cleanly | Deleting a planted file is a fix; an unread parent still blocks verification |
| R05 stale on any new principal | Ignores UID 0 accounts and Administrators | They always have access and are reviewed through R11 |
| R17 any shell-capable program | Editors, pagers and interpreters always; other tools only with open arguments | A fixed rsync `--server` rule is the narrowed form the recommendation asks for |
| WPF | Avalonia | One desktop app for Windows and Linux |

## Ask is a grammar, not a model

`vera ask` (and the Ask page in the app and demo) answers plain-language questions with a small fixed grammar and a name resolver, not a language model. Reasons: answers must be reproducible evidence; the scan never leaves the machine; and a wrong reading has to be visible. Every answer starts with "Understood: …" and lists any guess it made ("jhon" → john, "3 objects are named budget; using /srv/finance/budget"). When it cannot match a name it says so, and says when an account existed in the previous scan but was removed. The optional AI explainer (`src/Vera.Ai`) stays separate and off by default.

## Performance work stays behind tests

Every speed-up that changes how something is computed has a test that pins it to the original: the streaming snapshot hash is compared byte-for-byte with the reference definition, memoised rules run inside the same lab tests, and the kernel oracle still runs 11,112 checks. `VERA_PROFILE=1` prints each stage's time and memory, so regressions show up in a normal run.
