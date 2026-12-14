# Downloads VERA's typefaces (IBM Plex, SIL OFL 1.1) into src/Vera.App/Assets/Fonts.
$d = Join-Path $PSScriptRoot '..\src\Vera.App\Assets\Fonts'
$base = 'https://github.com/google/fonts/raw/main/ofl'
$files = 'ibmplexsans/IBMPlexSans-Regular.ttf','ibmplexsans/IBMPlexSans-Medium.ttf','ibmplexsans/IBMPlexSans-SemiBold.ttf','ibmplexsans/IBMPlexSans-Bold.ttf',
         'ibmplexsanscondensed/IBMPlexSansCondensed-SemiBold.ttf','ibmplexmono/IBMPlexMono-Regular.ttf','ibmplexmono/IBMPlexMono-Medium.ttf'
foreach ($f in $files) { Invoke-WebRequest "$base/$f" -OutFile (Join-Path $d (Split-Path $f -Leaf)) }
Write-Host "fonts in $d"
