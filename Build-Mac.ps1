# Builds build/bin/Credenza.app. Run on a mac.
param(
    [switch]$Clean,
    # explicit datestamp like 20261110-090515, blank = the clock. the installer scripts pass this
    [string]$Stamp = '',
    [switch]$SkipTests,
    [switch]$Universal
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

if (-not $IsMacOS) { throw 'Build-Mac.ps1 needs to run on macOS' }

# wails lives in ~/go/bin, usually not on PATH
$wails = (Get-Command wails -ErrorAction SilentlyContinue).Source
if (-not $wails) { $wails = Join-Path $HOME 'go/bin/wails' }
if (-not (Test-Path $wails)) { throw "wails not found - go install github.com/wailsapp/wails/v2/cmd/wails@latest" }

if (-not $SkipTests) {
    Write-Host 'go test...'
    go test ./...
    if ($LASTEXITCODE) { throw 'tests failed' }
}

# datestamp version, shows in the app header
$stamp = if ($Stamp) { $Stamp } else { Get-Date -Format 'yyyyMMdd-HHmmss' }
$wailsArgs = @('build', '-ldflags', "-X main.buildVersion=$stamp")
if ($Clean)     { $wailsArgs += '-clean' }
if ($Universal) { $wailsArgs += @('-platform', 'darwin/universal') }

$app = Join-Path $PSScriptRoot 'build/bin/Credenza.app'
$bin = "$app/Contents/MacOS/Credenza"
$before = if (Test-Path $bin) { (Get-Item $bin).LastWriteTimeUtc } else { [datetime]::MinValue }

# wails' own self-sign step fails inside Dropbox (xattr detritus) so its exit
# code alone isn't trusted. a binary that didn't change means the compile failed
& $wails @wailsArgs
$wailsExit = $LASTEXITCODE
# if (-not (Test-Path "$app/Contents/MacOS/Credenza")) { throw 'wails build did not produce Credenza.app' }
if (-not (Test-Path $bin) -or (Get-Item $bin).LastWriteTimeUtc -le $before) {
    throw "wails build failed (exit $wailsExit), Credenza.app was not updated - see the output above"
}

# ad-hoc sign. keychain will re-prompt on next unlock, thats expected
xattr -cr $app
codesign --force --deep -s - $app
if ($LASTEXITCODE) { throw 'codesign failed' }
codesign -v $app
if ($LASTEXITCODE) { throw 'signature did not verify' }

# the .app folder keeps its old date since only Contents/MacOS changes, so
# finder shows it as stale. touch it and nudge launchservices
touch $app
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f $app

Write-Host "Built $app ($stamp)"

# mac keeps the old process alive, reopening just focuses it
if (Get-Process -Name Credenza -ErrorAction SilentlyContinue) {
    Write-Warning 'Credenza is still running the old build - quit it (Cmd+Q) and reopen'
}
