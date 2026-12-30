#Requires -RunAsAdministrator
# Removes everything seed-lab.ps1 created. Disposable VMs only.
if (Get-SmbShare 'Shared$' -ErrorAction SilentlyContinue) { Remove-SmbShare 'Shared$' -Force }
takeown /f C:\Lab\Locked /r /d y 2>$null | Out-Null
Remove-Item C:\Lab, C:\Tools, C:\Users\Public\Libraries\updater.exe -Recurse -Force -ErrorAction SilentlyContinue
foreach ($u in 'John','Sarah','Mike','Old-Temp','Contractor1','svc-deploy','it-amir','it-beth','it-chen','it-dana','it-eli') { Remove-LocalUser $u -ErrorAction SilentlyContinue }
foreach ($g in 'Finance-Users','Payroll-Access','HR-Users','Contractors','Lab-Admins') { Remove-LocalGroup $g -ErrorAction SilentlyContinue }
$mp = [Environment]::GetEnvironmentVariable('Path', 'Machine') -replace [regex]::Escape(';C:\Tools\bin'), ''
[Environment]::SetEnvironmentVariable('Path', $mp, 'Machine')
Write-Host 'lab removed'
