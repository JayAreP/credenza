# Builds build/bin/Credenza.exe. Runs on windows, or cross-compiles from a mac.
param(
    [switch]$Clean,
    # explicit datestamp like 20261110-090515, blank = the clock. use the mac build's stamp for a release
    [Alias('Stamp')]
    [ValidatePattern('^\d{8}-\d{6}$')]
    [string]$Version = '',
    [switch]$SkipTests,
    [ValidateSet('amd64', 'arm64')]
    [string]$Arch = 'amd64'
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$exe = if ($IsWindows) { 'wails.exe' } else { 'wails' }
$wails = (Get-Command wails -ErrorAction SilentlyContinue).Source
if (-not $wails) { $wails = Join-Path $HOME "go/bin/$exe" }
if (-not (Test-Path $wails)) { throw "wails not found - go install github.com/wailsapp/wails/v2/cmd/wails@latest" }

# tests run for the host os, cross-built tests wouldnt run here anyway
if (-not $SkipTests) {
    Write-Host 'go test...'
    go test ./...
    if ($LASTEXITCODE) { throw 'tests failed' }
}

# datestamp version, shows in the app header
$stamp = if ($Version) { $Version } else { Get-Date -Format 'yyyyMMdd-HHmmss' }
$wailsArgs = @('build', '-trimpath', '-platform', "windows/$Arch", '-ldflags', "-X main.buildVersion=$stamp")
if ($Clean) { $wailsArgs += '-clean' }

& $wails @wailsArgs
if ($LASTEXITCODE) { throw 'wails build failed' }

$out = Join-Path $PSScriptRoot 'build/bin/Credenza.exe'
if (-not (Test-Path $out)) { throw 'wails build did not produce Credenza.exe' }

# credenzacli.exe - same code, plain go build so it's a console program. wails
# builds Credenza.exe as a gui exe with no console to print to. main() picks the
# cli by the exe name
$cli = Join-Path $PSScriptRoot 'build/bin/credenzacli.exe'
$saved = @{ GOOS = $env:GOOS; GOARCH = $env:GOARCH; CGO_ENABLED = $env:CGO_ENABLED }
try {
    $env:GOOS = 'windows'; $env:GOARCH = $Arch; $env:CGO_ENABLED = '0'
    go build -trimpath -ldflags "-s -w -X main.buildVersion=$stamp" -o $cli .
    if ($LASTEXITCODE) { throw 'credenzacli build failed' }
}
finally {
    foreach ($k in $saved.Keys) { Set-Item "env:$k" $saved[$k] -ErrorAction SilentlyContinue }
}

# unsigned - smartscreen will warn on first run until theres a real cert
Write-Host "Built $out ($stamp)"
Write-Host "Built $cli"
