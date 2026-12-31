#Requires -RunAsAdministrator
<#
  VERA Windows lab (section 11.1). Seeds one problem per Windows rule, plus negative controls.
  Target: a disposable Windows Server 2025, Server 2022 or Windows 11 VM. Never run on a real server.
  Idempotent: run again to restore the seeded state. Undo with reset-lab.ps1.
  The same objects and descriptors exist as a fixture in src/Vera.Lab/WindowsLab.cs, so tests run without Windows.
#>
$ErrorActionPreference = 'Stop'
function Say($m) { Write-Host "■ $m" -ForegroundColor DarkGreen }
function Grant($path, $who, $rights, [switch]$Deny, [switch]$ThisOnly) {
    $acl = Get-Acl $path
    $inh = if ($ThisOnly) { 'None' } else { 'ContainerInherit,ObjectInherit' }
    $type = if ($Deny) { 'Deny' } else { 'Allow' }
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($who, $rights, $inh, 'None', $type)))
    Set-Acl $path $acl
}
function Audit($path) {
    $acl = Get-Acl $path -Audit
    $acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule('Everyone', 'Write,Delete,ChangePermissions', 'ContainerInherit,ObjectInherit', 'None', 'Success')))
    Set-Acl $path $acl
}
# Removes the lab folders even when the seed made them hard to delete: C:\Lab\Locked lets only SYSTEM in, Budget is
# owned by John, Legal denies a group. Administrators take ownership first, then reset the ACLs, then delete.
function Clear-LabFolders {
    $ErrorActionPreference = 'Continue'   # takeown and icacls report on stderr; the Test-Path check below decides
    if (Get-SmbShare 'Shared$' -ErrorAction SilentlyContinue) { Remove-SmbShare 'Shared$' -Force }
    foreach ($p in 'C:\Lab', 'C:\Tools') {
        if (-not (Test-Path $p)) { continue }
        takeown /f $p /r /d y 2>&1 | Out-Null
        icacls $p /reset /t /c /q 2>&1 | Out-Null
        attrib -r -h -s "$p\*" /s /d 2>&1 | Out-Null
        Remove-Item $p -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path $p) { throw "Could not remove $p from an earlier run. Close any Explorer window or program using it, then run again." }
    }
    $f = 'C:\Users\Public\Libraries\updater.exe'
    if (Test-Path $f) { attrib -h -s $f; Remove-Item $f -Force }
}
function Protect($path) { $acl = Get-Acl $path; $acl.SetAccessRuleProtection($true, $true); Set-Acl $path $acl }

# ── accounts and groups ──
$pw = ConvertTo-SecureString 'Lab-Only-Passw0rd!' -AsPlainText -Force
foreach ($u in 'John','Sarah','Mike','Old-Temp','Contractor1','svc-deploy','it-amir','it-beth','it-chen','it-dana','it-eli') {
    if (-not (Get-LocalUser $u -ErrorAction SilentlyContinue)) { New-LocalUser $u -Password $pw -PasswordNeverExpires | Out-Null }
}
foreach ($g in 'Finance-Users','Payroll-Access','HR-Users','Contractors','Lab-Admins') {
    if (-not (Get-LocalGroup $g -ErrorAction SilentlyContinue)) { New-LocalGroup $g | Out-Null }
}
function Member($g, $m) { if (-not (Get-LocalGroupMember $g -Member $m -ErrorAction SilentlyContinue)) { Add-LocalGroupMember $g -Member $m } }
Member 'Finance-Users' 'John'; Member 'Finance-Users' 'Old-Temp'; Member 'HR-Users' 'Sarah'; Member 'Contractors' 'Contractor1'
# Standalone Windows cannot put a local group inside another local group (0xC000017B, wrong account type);
# only domain groups nest there. So people join Payroll-Access and Administrators directly.
Member 'Payroll-Access' 'John'; Member 'Payroll-Access' 'Old-Temp'                    # John → Payroll-Access → Modify
foreach ($a in 'it-amir','it-beth','it-chen','it-dana','it-eli') { Member 'Lab-Admins' $a; Member 'Administrators' $a }
Member 'Administrators' 'svc-deploy'                                                    # 7 administrators → R11
Disable-LocalUser 'Old-Temp'                                                  # disabled, still in Finance-Users → R12
Say 'accounts and groups'

# ── folders ──
Clear-LabFolders
New-Item C:\Lab -ItemType Directory | Out-Null
# Only SYSTEM and Administrators inherit; Users may open C:\Lab itself but get nothing below it. Copying C:\'s entries
# instead would give every user "create files" everywhere and read access to the Confidential folders.
icacls C:\Lab /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' 'Users:(RX)' | Out-Null

New-Item C:\Lab\Shared -ItemType Directory | Out-Null
Grant C:\Lab\Shared 'Everyone' 'Modify'                                       # → R01, 200 inheriting subfolders
1..200 | ForEach-Object { New-Item ("C:\Lab\Shared\team-{0:000}" -f $_) -ItemType Directory | Out-Null }
if (Get-SmbShare 'Shared$' -ErrorAction SilentlyContinue) { Remove-SmbShare 'Shared$' -Force }
New-SmbShare -Name 'Shared$' -Path C:\Lab\Shared -FullAccess 'Everyone' | Out-Null   # → R04

New-Item C:\Lab\Board -ItemType Directory | Out-Null
Protect C:\Lab\Board
$acl = Get-Acl C:\Lab\Board; $acl.Access | Where-Object { $_.IdentityReference -match 'Users$' } | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }; Set-Acl C:\Lab\Board $acl
Grant C:\Lab\Board 'NT AUTHORITY\Authenticated Users' 'ReadAndExecute'        # → R02 (Restricted: Critical)
'minutes-2026-q3.pdf','minutes-2026-q4.pdf','acquisition-shortlist.xlsx' | ForEach-Object { Set-Content "C:\Lab\Board\$_" 'board material' }
Audit C:\Lab\Board

New-Item C:\Lab\Finance -ItemType Directory | Out-Null
Grant C:\Lab\Finance 'Finance-Users' 'ReadAndExecute'
New-Item C:\Lab\Finance\Payroll -ItemType Directory | Out-Null
Protect C:\Lab\Finance\Payroll
$acl = Get-Acl C:\Lab\Finance\Payroll; $acl.Access | Where-Object { $_.IdentityReference -notmatch 'SYSTEM|Administrators' } | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }; Set-Acl C:\Lab\Finance\Payroll $acl
Grant C:\Lab\Finance\Payroll 'Payroll-Access' 'Modify'                        # no SACL → R13; no review → R05
Set-Content C:\Lab\Finance\Payroll\salaries-2026.xlsx 'payroll'
New-Item C:\Lab\Finance\Budget -ItemType Directory | Out-Null
Set-Content C:\Lab\Finance\Budget\fy27.xlsx 'budget'
Audit C:\Lab\Finance\Budget                                                  # before the owner changes: Set-Acl writes the owner back,
icacls C:\Lab\Finance\Budget /setowner John /T | Out-Null                    # and Windows refuses another account as owner that way → R09
New-Item C:\Lab\Finance\Reports -ItemType Directory | Out-Null
Protect C:\Lab\Finance\Reports                                                # same classification as parent → R10
New-Item C:\Lab\Finance\Audit -ItemType Directory | Out-Null
Protect C:\Lab\Finance\Audit; Audit C:\Lab\Finance\Audit                     # Restricted under untagged parent: intended boundary (negative control)

New-Item C:\Lab\HR -ItemType Directory | Out-Null
Grant C:\Lab\HR 'HR-Users' 'Modify'
Grant C:\Lab\HR 'Sarah' 'Modify'                                              # → R06
Grant C:\Lab\HR 'Mike' 'ReadAndExecute'                                       # Mike is deleted below → R07
Audit C:\Lab\HR
Set-Content C:\Lab\HR\performance-reviews.docx 'reviews'
Set-Content C:\Lab\HR\grievances.docx 'cases'
# a program hidden in an alternate data stream of a document (PowerShell's own stream support; 'file:stream' is not a valid path to Test-Path)
$bytes = if ($PSVersionTable.PSVersion.Major -ge 6) { @{ AsByteStream = $true } } else { @{ Encoding = 'Byte' } }   # PowerShell 7 renamed it
Set-Content -Path C:\Lab\HR\grievances.docx -Stream 'payload.exe' -Value ([IO.File]::ReadAllBytes('C:\Windows\System32\whoami.exe')) @bytes   # → R19, R22
Remove-LocalUser 'Mike'

New-Item C:\Lab\Legal -ItemType Directory | Out-Null
Grant C:\Lab\Legal 'Contractors' 'FullControl' -Deny                         # → R08
New-Item C:\Lab\Clean -ItemType Directory | Out-Null
Grant C:\Lab\Clean 'Finance-Users' 'Modify'                                   # negative control
New-Item C:\Lab\Projects -ItemType Directory | Out-Null
$acl = Get-Acl C:\Lab\Projects
$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule('CREATOR OWNER', 'FullControl', 'ContainerInherit,ObjectInherit', 'InheritOnly', 'Allow')))
Set-Acl C:\Lab\Projects $acl                                                  # inherit-only (negative control)
New-Item C:\Lab\Locked -ItemType Directory | Out-Null
Set-Content C:\Lab\Locked\sealed.txt 'only SYSTEM may read this'
icacls C:\Lab\Locked /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' | Out-Null
icacls C:\Lab\Locked /setowner SYSTEM /T | Out-Null                           # not even the owner is an administrator:
# only backup mode (SeBackupPrivilege, elevated scan) can read it → R10 for its inheritance break; without it, a scan error

New-Item C:\Tools\bin -ItemType Directory -Force | Out-Null
# like C:\Lab: without this, C:\Tools inherits "Users may create files" from C:\ and is a finding of its own
icacls C:\Tools /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' 'Users:(OI)(CI)RX' | Out-Null
Grant C:\Tools\bin 'BUILTIN\Users' 'Modify'                                   # → R01, R03
$mp = [Environment]::GetEnvironmentVariable('Path', 'Machine')
if ($mp -notmatch [regex]::Escape('C:\Tools\bin')) { [Environment]::SetEnvironmentVariable('Path', "$mp;C:\Tools\bin", 'Machine') }

New-Item C:\Users\Public\Libraries -ItemType Directory -Force | Out-Null
Copy-Item C:\Windows\System32\whoami.exe C:\Users\Public\Libraries\updater.exe -Force
attrib +h +s C:\Users\Public\Libraries\updater.exe                            # → R19

auditpol /set /subcategory:"File System" /success:disable /failure:disable | Out-Null   # → R14
wevtutil sl Security /ms:20971520                                                         # 20 MB → R14
Say 'folders, share, deny, streams, hidden PE, PATH, auditing off'

@"
host,path,level
,C:\Lab\Shared,Internal
,C:\Lab\Board,Restricted
,C:\Lab\Finance\Payroll,Restricted
,C:\Lab\Finance\Budget,Confidential
,C:\Lab\Finance\Audit,Restricted
,C:\Lab\HR,Confidential
,C:\Lab\Clean,Internal
"@ | Set-Content C:\Lab\vera-lab-classification.csv
Say 'seeded. Next: vera scan --root C:\Lab --root C:\Tools --root C:\Users\Public\Libraries ; vera classify --import C:\Lab\vera-lab-classification.csv ; vera analyze'
