# Rules

23 deterministic rules. Each declares the platforms it runs on, a base likelihood, its control mapping and a rationale, and has a passing and a failing test.
Thresholds, broad groups, allowed owners, boundaries and shell-capable programs live in `config/rules.json`. Stock entries that are not findings live in `config/baseline.*.json`.

| ID | Rule | Platforms | L | Controls | Why it matters |
| --- | --- | --- | --- | --- | --- |
| R01 | Broad principal can write | Windows + Linux | 5 | ISO 5.15, 8.3 · CIS 3.3 | When anyone can change, replace or delete content, integrity depends on nobody choosing to. |
| R02 | Broad principal can read sensitive data | Windows + Linux | 4 | ISO 5.15, 8.3 · CIS 3.3 | Confidential and Restricted data must only be readable by the people who need it. |
| R03 | Writable system or PATH folder | Windows + Linux | 4 | ISO 8.2, 8.3 · CIS 3.3 | A folder on a privileged search path that ordinary users can write lets them plant programs that run as root or SYSTEM. |
| R04 | Share or export open to everyone | Windows + Linux | 5 | ISO 5.15, 8.3 · CIS 3.3 | A share that lets anyone on the network write is the widest door there is. |
| R05 | Restricted folder without a current review | Windows + Linux | 3 | ISO 5.18 · CIS 6.8 | Access to Restricted data must be re-confirmed by its owner at least every 180 days. |
| R06 | Access granted to individuals | Windows + Linux | 2 | ISO 5.15, 5.18 · CIS 6.8 | Grants to people instead of roles are invisible to joiner-mover-leaver processes and outlive job changes. |
| R07 | Orphaned principal | Windows + Linux | 2 | ISO 5.18 · CIS 5.3 | Entries for deleted accounts cannot be reviewed, and on Linux a new account that reuses the ID silently inherits the access. |
| R08 | Explicit deny entry | Windows | 2 | ISO 5.15 | Deny entries make access hard to reason about and to review; prefer removing the grant. |
| R09 | Unexpected owner | Windows + Linux | 2 | ISO 5.18 · CIS 3.3 | The owner can always change permissions, so ownership of sensitive data must sit with an administrative principal. |
| R10 | Unplanned inheritance break | Windows + Linux | 2 | ISO 5.15 | A folder that stops inheriting drifts away from its parent's access model without anyone deciding it should. |
| R11 | Too many privileged accounts | Windows + Linux | 3 | ISO 8.2 · CIS 5.4 | Every account that can become root or Administrator is a full compromise path; keep the set small and known. |
| R12 | Dormant account with access | Windows + Linux | 3 | ISO 5.16, 5.18 · CIS 5.3 | Accounts nobody uses are accounts nobody watches. A locked Linux password does not stop SSH key logins. |
| R13 | Sensitive folder not audited | Windows + Linux | 3 | ISO 8.15 · CIS 8.2 | Without auditing, nobody can answer who changed or read sensitive data after the fact. |
| R14 | Host auditing inadequate | Windows + Linux | 3 | ISO 8.15, 8.16 · CIS 8.2, 8.3 | History depends on logging being on and on logs being kept long enough to be read. |
| R15 | Unexpected setuid or setgid file | Linux | 4 | ISO 8.2, 8.18 · CIS 3.3 | A setuid program runs with its owner's privileges for whoever starts it; one that no package installed is not maintained by anyone. |
| R16 | Dangerous file capability | Linux | 4 | ISO 8.2, 8.18 | Capabilities such as cap_setuid or cap_dac_override give a program most of root's power without the setuid bit showing in ls. |
| R17 | Over-broad sudo rule | Linux | 4 | ISO 8.2, 5.15 · CIS 5.4 | Editors, pagers and interpreters run through sudo can start a root shell; NOPASSWD removes the last check. |
| R18 | Unsafe SSH authorized keys | Linux | 3 | ISO 5.16, 5.17 | An authorized key is a password that never expires; anyone who can write the file can add their own. |
| R19 | Hidden executable in a writable location | Windows + Linux | 4 | ISO 8.7 | Programs hidden in places anyone can write are a classic staging pattern. VERA reports the exposure; it does not judge whether the file is malicious. |
| R20 | Temp mount allows setuid or execution | Linux | 3 | ISO 8.9 · CIS 4.1 | World-writable temporary storage that allows execution and setuid is where dropped programs run from. |
| R21 | Immutable or append-only file | Linux | 2 | ISO 8.9 | The immutable attribute blocks even root, so it can stop remediation and keep planted files in place. |
| R22 | Alternate data stream in sensitive folder | Windows | 2 | ISO 8.3 | Named streams hide data from Explorer and dir; in sensitive folders they can carry data out of sight. |
| R23 | Home folder open to others | Linux | 3 | ISO 5.15, 8.3 | Home folders hold keys, history and personal data; other users should not be able to list or enter them. |

## Scoring

Score = Impact × Likelihood. Impact comes from the folder's classification: Public 1, Internal 2 (and Unclassified), Confidential 4, Restricted 5. Likelihood is the rule's base value, plus 1 when the object is reachable over a share or export that is itself open, capped at 5.

| Score | Rating |
| --- | --- |
| 1–4 | Low |
| 5–9 | Medium |
| 10–16 | High |
| 17–25 | Critical |

## Cannot evaluate is not pass

When a rule's input could not be read (R13 without SeSecurityPrivilege, R12 without shadow access, R04 without the share ACL), it records "cannot evaluate" for that target and raises nothing. A finding whose rule could not evaluate is never marked Verified. Nor is one that a baseline entry, a policy setting or a lower classification now hides: it is closed as "not a fix".

## Remediation

Every finding carries a generated command for its platform, escaped for PowerShell or POSIX single-quoted strings. VERA never runs them. Sudo rules are never generated: the recommendation names the file and line to change with `visudo`.
