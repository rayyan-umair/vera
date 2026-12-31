# Builds, tests and publishes VERA on Windows. The desktop app needs nuget.org; everything else needs no packages.
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
$projects = 'src/Vera.Core','src/Vera.Engine','src/Vera.Bundle','src/Vera.Data','src/Vera.Timeline','src/Vera.Collect.Linux','src/Vera.Collect.Windows','src/Vera.Reports','src/Vera.Ai','src/Vera.Lab','src/Vera.Cli','tests/Vera.Tests'
# PowerShell does not stop when a program fails: without these checks a failed test still ended in "published"
function Check($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE)" } }
foreach ($p in $projects) { dotnet build $p -c Release -nologo -v q; Check "building $p" }
dotnet run --project tests/Vera.Tests -c Release --no-build
Check 'the test suite'
dotnet publish src/Vera.Cli -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -o out/vera-win-x64 -nologo -v q
Check 'publishing vera'
Copy-Item config out/vera-win-x64 -Recurse -Force   # into the folder: naming ...\config would nest a copy inside an earlier one
dotnet publish src/Vera.App -c Release -r win-x64 --self-contained -o out/vera-app-win-x64 -nologo -v q
Check 'publishing the desktop app'
Copy-Item config out/vera-app-win-x64 -Recurse -Force
# The app's setup wizard schedules scans with vera.exe, so the CLI travels with the app, in cli\.
# Never beside VERA.exe: Windows file names ignore case, so vera.exe would overwrite the app.
New-Item -ItemType Directory -Force out/vera-app-win-x64/cli | Out-Null
Copy-Item out/vera-win-x64/vera.exe out/vera-app-win-x64/cli/ -Force
$app = Get-Item out/vera-app-win-x64/VERA.exe
if ($app.VersionInfo.FileDescription -cmatch '^vera$' -or $app.Length -eq (Get-Item out/vera-win-x64/vera.exe).Length) { throw 'out/vera-app-win-x64/VERA.exe is the command-line program, not the desktop app' }
Write-Host '■ out/vera-win-x64/vera.exe and out/vera-app-win-x64/VERA.exe (with cli/vera.exe)'
