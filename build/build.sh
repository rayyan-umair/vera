#!/usr/bin/env bash
# Builds and tests everything that needs no packages (all of VERA except the desktop app), then publishes the CLI.
set -euo pipefail
cd "$(dirname "$0")/.."
for p in src/Vera.Core src/Vera.Engine src/Vera.Bundle src/Vera.Data src/Vera.Timeline src/Vera.Collect.Linux src/Vera.Collect.Windows src/Vera.Reports src/Vera.Ai src/Vera.Lab src/Vera.Cli tests/Vera.Tests; do
  dotnet build "$p" -c Release -nologo -v q
done
dotnet run --project tests/Vera.Tests -c Release --no-build
RID=${RID:-linux-x64}
dotnet publish src/Vera.Cli -c Release -r "$RID" --self-contained -p:PublishSingleFile=true -o "out/vera-$RID" -nologo -v q
cp -r config "out/vera-$RID/"
echo "■ out/vera-$RID/vera"
# Desktop app (needs nuget.org): dotnet build src/Vera.App -c Release
