# Builds, tests and publishes VERA on Windows. The desktop app needs nuget.org; everything else needs no packages.
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
$projects = 'src/Vera.Core','src/Vera.Engine','src/Vera.Bundle','src/Vera.Data','src/Vera.Timeline','src/Vera.Collect.Linux','src/Vera.Collect.Windows','src/Vera.Reports','src/Vera.Ai','src/Vera.Lab','src/Vera.Cli','tests/Vera.Tests'
foreach ($p in $projects) { dotnet build $p -c Release -nologo -v q }
dotnet run --project tests/Vera.Tests -c Release --no-build
dotnet publish src/Vera.Cli -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -o out/vera-win-x64 -nologo -v q
Copy-Item config out/vera-win-x64/config -Recurse -Force
dotnet publish src/Vera.App -c Release -r win-x64 --self-contained -o out/vera-app-win-x64 -nologo -v q
Copy-Item config out/vera-app-win-x64/config -Recurse -Force
# the app's setup wizard schedules scans with vera.exe, so the CLI travels with the app
Copy-Item out/vera-win-x64/vera.exe out/vera-app-win-x64/ -Force
Write-Host '■ out/vera-win-x64/vera.exe and out/vera-app-win-x64/VERA.exe'
