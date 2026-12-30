#Requires -RunAsAdministrator
# Removes everything seed-lab.ps1 created. Disposable VMs only.
$ErrorActionPreference = 'Stop'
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
Clear-LabFolders
foreach ($u in 'John','Sarah','Mike','Old-Temp','Contractor1','svc-deploy','it-amir','it-beth','it-chen','it-dana','it-eli') { Remove-LocalUser $u -ErrorAction SilentlyContinue }
foreach ($g in 'Finance-Users','Payroll-Access','HR-Users','Contractors','Lab-Admins') { Remove-LocalGroup $g -ErrorAction SilentlyContinue }
$mp = [Environment]::GetEnvironmentVariable('Path', 'Machine') -replace [regex]::Escape(';C:\Tools\bin'), ''
[Environment]::SetEnvironmentVariable('Path', $mp, 'Machine')
Write-Host 'lab removed'
