#Requires -RunAsAdministrator
# Pass two of the demo on Windows: apply VERA's fixes so the next scan can verify them.
# C:\Lab\Legal (R08) is deliberately left alone to show Verification failed.
# Get-Acl -Audit: Set-Acl writes back what it was given, so without it the folder's auditing is erased
$acl = Get-Acl C:\Lab\Shared -Audit
$acl.Access | Where-Object { $_.IdentityReference -eq 'Everyone' -and -not $_.IsInherited } | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule('Finance-Users', 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
Set-Acl C:\Lab\Shared $acl                                                                     # R01
Revoke-SmbShareAccess -Name 'Shared$' -AccountName 'Everyone' -Force | Out-Null
Grant-SmbShareAccess -Name 'Shared$' -AccountName 'Finance-Users' -AccessRight Change -Force | Out-Null   # R04
icacls C:\Lab\HR /remove:g Sarah | Out-Null                                                     # R06
$acl = Get-Acl C:\Lab\HR -Audit; $acl.Access | Where-Object { $_.IdentityReference -like 'S-1-5-21-*' } | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }; Set-Acl C:\Lab\HR $acl   # R07
Remove-Item 'C:\Lab\HR\grievances.docx' -Stream 'payload.exe'                                  # R19, R22
Remove-Item C:\Users\Public\Libraries\updater.exe -Force                                        # R19
$acl = Get-Acl C:\Lab\Finance\Payroll -Audit
$acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule('Everyone', 'Write,Delete,ChangePermissions', 'ContainerInherit,ObjectInherit', 'None', 'Success')))
Set-Acl C:\Lab\Finance\Payroll $acl                                                             # R13
auditpol /set /subcategory:"File System" /success:enable | Out-Null
wevtutil sl Security /ms:201326592                                                              # R14
Write-Host '■ fixes applied' -ForegroundColor DarkGreen
