#!/usr/bin/env bash
# Downloads VERA's typefaces (IBM Plex, SIL OFL 1.1) into src/Vera.App/Assets/Fonts.
set -euo pipefail
d="$(dirname "$0")/../src/Vera.App/Assets/Fonts"
base=https://github.com/google/fonts/raw/main/ofl
for f in ibmplexsans/IBMPlexSans-Regular.ttf ibmplexsans/IBMPlexSans-Medium.ttf ibmplexsans/IBMPlexSans-SemiBold.ttf ibmplexsans/IBMPlexSans-Bold.ttf \
         ibmplexsanscondensed/IBMPlexSansCondensed-SemiBold.ttf ibmplexmono/IBMPlexMono-Regular.ttf ibmplexmono/IBMPlexMono-Medium.ttf; do
  curl -fsSL -o "$d/$(basename "$f")" "$base/$f"
done
echo "fonts in $d"
