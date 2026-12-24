#Requires -Version 7.0

<#
.SYNOPSIS
    Builds Credenza.app and wraps it in a drag-to-Applications .dmg. Run on a mac.

.DESCRIPTION
    A dmg rather than a .pkg - the app is one self-contained bundle and needs nothing
    outside it, so there's nothing for a pkg installer to do.

    The app is ad-hoc signed, not notarized. A downloaded copy gets quarantined and
    gatekeeper blocks the first open: right-click > Open, or
    xattr -dr com.apple.quarantine /Applications/Credenza.app

.PARAMETER Version
    Datestamp like 20261110-090515. Blank = the clock. The app and the dmg get the
    same stamp.

.EXAMPLE
    ./build-mac-installer.ps1
#>

param(
    [string]$Version = '',
    [switch]$SkipBuild,
    [switch]$SkipTests,
    [switch]$Universal,
    [string]$OutputDir = 'installer/dist'
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

if (-not $IsMacOS) { throw 'build-mac-installer.ps1 needs macOS' }

if (-not $Version) {
    if ($SkipBuild) { throw '-SkipBuild needs -Version so the dmg name matches the app' }
    $Version = Get-Date -Format 'yyyyMMdd-HHmmss'
}
Write-Host "Version: $Version" -ForegroundColor Green

$app = Join-Path $PSScriptRoot 'build/bin/Credenza.app'
if (-not $SkipBuild) {
    & (Join-Path $PSScriptRoot 'Build-Mac.ps1') -Stamp $Version -SkipTests:$SkipTests -Universal:$Universal
}
if (-not (Test-Path $app)) { throw "Credenza.app not found at $app" }

$outputPath = if ([IO.Path]::IsPathRooted($OutputDir)) { $OutputDir } else { Join-Path $PSScriptRoot $OutputDir }
New-Item -ItemType Directory -Path $outputPath -Force | Out-Null

# stage outside dropbox - it keeps re-adding xattrs, which breaks the signature
# once the bundle is copied
$work  = Join-Path ([IO.Path]::GetTempPath()) 'Credenza-dmg'
$stage = Join-Path $work 'stage'
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null

ditto --norsrc --noextattr --noacl $app (Join-Path $stage 'Credenza.app')
if ($LASTEXITCODE) { throw 'ditto failed' }
codesign -v (Join-Path $stage 'Credenza.app')
if ($LASTEXITCODE) { throw 'staged app signature is broken' }

# the drag target
ln -s /Applications (Join-Path $stage 'Applications')

$dmgName = "Credenza-$Version.dmg"
$dmg = Join-Path $work $dmgName
hdiutil create -volname 'Credenza' -srcfolder $stage -ov -format UDZO -quiet $dmg
if ($LASTEXITCODE) { throw 'hdiutil create failed' }

Move-Item -LiteralPath $dmg -Destination (Join-Path $outputPath $dmgName) -Force
Remove-Item $work -Recurse -Force

$out = Get-Item (Join-Path $outputPath $dmgName)
Write-Host "Built $($out.FullName) ($([math]::Round($out.Length / 1MB, 1)) MB)" -ForegroundColor Green
