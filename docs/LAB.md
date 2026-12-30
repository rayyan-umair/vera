# Test labs

## Linux (`lab/linux/`)

`seed-lab.sh` (idempotent; disposable VMs only) seeds one problem per Linux rule and negative controls. `activity.sh` generates real audited activity. `fix-lab.sh` applies the fixes for pass 2. `reset-lab.sh` removes everything.

| Lab object | Seeded problem | Expected |
| --- | --- | --- |
| `/srv/shared` + 200 subfolders | Mode 0777 on the top folder | One R01, affected 200; Samba guest share makes it network-exposed |
| Samba `shared`, NFS `/srv/exports` | Guest write; `*(rw,no_root_squash)` | Two R04 |
| `/srv/board` (Restricted) | Mode 0755 | R02 (Critical), R05 |
| `/opt/tools/bin` on root's PATH | Group `users` can write | R01, R03 |
| `/srv/finance/payroll` (Restricted) | `group:finance:rwx` with mask `r-x`; no review; no audit rule | R05, R13; john reads but cannot write |
| `/srv/hr` (Confidential) | Named entries for sarah and mike; mike deleted | R06, R07 |
| `/srv/finance/budget` (Confidential) | Owned by john | R09 |
| `/srv/finance/reports` | Default ACL removed | R10 |
| Host | `toor` has UID 0; sudo has 6 members | R11 |
| oldtemp | Password locked, login shell, authorized key | R12 |
| root | Accepts SSH keys | R18 |
| `/usr/local/bin/backup-helper` | Setuid root, no package | R15 |
| `/usr/local/bin/py3` | `cap_setuid` | R16 |
| `/etc/sudoers.d/50-contractors` | contractor1 NOPASSWD vim | R17 |
| `/tmp/.cache-x/...`, `/dev/shm/.k` | Hidden ELF files | Two R19 |
| `/tmp`, `/dev/shm` | No `nosuid`/`noexec` | R20 |
| `/etc/vera-test.conf` | Immutable | R21 |
| `/home/sarah` | Mode 0755 | R23 |
| Host | Audit log 40 MB; journald volatile | R14 |

Negative controls: `/srv/clean`, `/tmp` itself (1777), package-owned setuid binaries, `/srv/finance/audit` (an intended boundary that has been reviewed).

## Windows (`lab/windows/`)

`seed-lab.ps1`, `fix-lab.ps1` and `reset-lab.ps1` do the same on a disposable Windows Server 2025, 2022 or Windows 11 VM. `run-lab.ps1` runs the whole two-pass lab in one go (seed, scan, classify, analyse, fix, re-scan, signed evidence pack) and leaves `C:\VERA-lab\vera.db` for the desktop app. The same objects and descriptors exist as a fixture in `src/Vera.Lab/WindowsLab.cs`; the tests and the demo use the fixture because the build machine has no Windows. Run the scripts and `vera scan --root C:\Lab --root C:\Tools --root C:\Users\Public\Libraries` to get live data. Expect one finding the fixture does not have: `C:\Lab\Locked` lets only SYSTEM in and is owned by SYSTEM, so only backup mode (an elevated scan with SeBackupPrivilege) can read it; R10 then reports its inheritance break. The fixture models a scan without backup rights, where it is a scan error. Your VM's own administrator account also counts towards R11.

## Oracles

- **Linux kernel** (`KernelOracleTests`): random trees with modes, owners, ACLs, masks and sticky bits; VERA vs `access(2)` run as four real accounts. 11,112 checks per run.
- **Windows Authz** (`AuthzOracleTests`): 2,500 random descriptors; VERA vs `AuthzAccessCheck` with MAXIMUM_ALLOWED. Runs on Windows CI.
- **Shell equivalents** (`Discovery_matches_its_shell_equivalent`): each Discovery query returns the same set as its `find` or `getcap` command.
