#Requires -RunAsAdministrator
<#
  The Windows lab, end to end, on a disposable Windows VM (the Windows counterpart of lab/run-demo.sh):
  seed -> pass 1 scan -> classify -> analyse -> apply the fixes -> pass 2 scan (fixes verified) -> signed evidence pack.

  Run from the repository root in an elevated PowerShell, after build\build.ps1:
      .\lab\windows\run-lab.ps1
      .\lab\windows\run-lab.ps1 -Vera .\out\vera-win-x64\vera.exe -Out C:\VERA-lab
  Results: C:\VERA-lab\vera.db (open it with the desktop app), transcripts, bundles and the evidence pack.
  Never run this on a real server: it creates local users, a share, ACLs and changes audit policy.
#>
param(
    [string]$Vera = (Join-Path $PSScriptRoot '..\..\out\vera-win-x64\vera.exe'),
    [string]$Out = 'C:\VERA-lab'
)
$ErrorActionPreference = 'Stop'
# VERA's piped output is UTF-8; without this Windows PowerShell decodes it with the old code page (✓ shows as √)
[Console]::OutputEncoding = [Text.Encoding]::UTF8
# the lab is a fixed script: every vera call gets --settings none, so settings saved by vera setup on this VM are ignored.
# (Not $env:VERA_SETTINGS: that would stay set in this PowerShell window and switch settings off for whatever runs next.)
function Say($m) { Write-Host "== $m" -ForegroundColor Cyan }

if (-not (Test-Path $Vera)) { throw "vera.exe not found at $Vera. Run .\build\build.ps1 first, or pass -Vera <path>." }
$Vera = (Resolve-Path $Vera).Path
$cfg = Join-Path (Split-Path $Vera) 'config'
if (-not (Test-Path $cfg)) { $cfg = Join-Path $PSScriptRoot '..\..\config' }
$db = Join-Path $Out 'vera.db'
$roots = @('--root', 'C:\Lab', '--root', 'C:\Tools', '--root', 'C:\Users\Public\Libraries')  # only the Public folder the lab seeds

if (Test-Path $Out) { Remove-Item $Out -Recurse -Force }
$T = Join-Path $Out 'transcripts'
New-Item -ItemType Directory -Force (Join-Path $Out 'bundles'), $T | Out-Null

# vera <command> [args] with the lab database and config; the output is kept as a transcript
function V([string]$name) {
    # Windows PowerShell turns any stderr line from a program into an error, and this script stops on errors.
    # VERA writes progress and warnings there, so success is judged by its exit code alone.
    # Each line is shown and saved as it arrives, so a slow step is visible while it runs.
    $ErrorActionPreference = 'Continue'
    $rest = $args
    $file = Join-Path $T "$name.txt"
    Set-Content -Path $file -Value "> vera $($rest -join ' ')"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    & $Vera @rest --db $db --config $cfg --settings none 2>&1 | ForEach-Object { $line = "$_"; Write-Host $line; Add-Content -Path $file -Value $line }
    $code = $LASTEXITCODE
    Write-Host ("   ({0} took {1:N1} s)" -f $rest[0], $sw.Elapsed.TotalSeconds) -ForegroundColor DarkGray
    if ($code -ne 0) { throw "vera $($rest[0]) failed with exit code $code (see $file)" }
}

Say 'seed the lab'
& (Join-Path $PSScriptRoot 'seed-lab.ps1')

Say 'pass 1: scan'
V scan-pass1 scan @roots --out (Join-Path $Out 'bundles\pass1.vbundle')
V classify classify --import 'C:\Lab\vera-lab-classification.csv'
V analyze-pass1 analyze --host $env:COMPUTERNAME
V findings-pass1 findings --host $env:COMPUTERNAME

Say 'owners apply the fixes'
& (Join-Path $PSScriptRoot 'fix-lab.ps1')

Say 'pass 2: scan again; fixed findings are verified, claims without a fix are refused'
V scan-pass2 scan @roots --out (Join-Path $Out 'bundles\pass2.vbundle')
V findings-pass2 findings --host $env:COMPUTERNAME --status all

Say 'signed evidence pack'
& $Vera keygen --out (Join-Path $Out 'vera-signing.pem') --settings none | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'vera keygen failed' }
V report report --out (Join-Path $Out 'evidence') --sign (Join-Path $Out 'vera-signing.pem') --bundles (Join-Path $Out 'bundles') --org 'VERA Lab'
& $Vera verify (Join-Path $Out 'evidence') --key (Join-Path $Out 'vera-signing.pub.pem') --settings none
if ($LASTEXITCODE -ne 0) { throw 'the evidence pack did not verify' }

$verified = (Select-String -Path (Join-Path $T 'findings-pass2.txt') -Pattern 'Verified' -AllMatches).Matches.Count
Say "done: $verified verified findings. Database: $db"
Write-Host "Open it in the desktop app:  .\out\vera-app-win-x64\VERA.exe $db"
Write-Host "Reports:                      $Out\evidence\reports\executive-summary.html"
