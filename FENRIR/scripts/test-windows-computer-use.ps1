param(
    [switch]$Interactive,
    [switch]$SkipFixture
)

$ErrorActionPreference = 'Stop'

if (-not $env:OS -or $env:OS -ne 'Windows_NT') {
    throw 'requires_interactive_windows_desktop: this test must run on Windows.'
}

$fixture = Join-Path $PSScriptRoot 'windows-computer-use-fixture.ps1'

Write-Host 'FENRIR Windows Computer Use Test'
Write-Host 'Coverage: WGC, PrintWindow failure, UIA, SendInput, UIPI, stop and release-all'
Write-Host 'This script requires an interactive Windows desktop; CI runners are not equivalent.'

Push-Location (Join-Path $PSScriptRoot '..\rust')
try {
    cargo test -p fenrir-runtime
} finally {
    Pop-Location
}

if (-not $SkipFixture) {
    if (-not $Interactive) {
        Write-Host 'requires_interactive_windows_desktop: rerun with -Interactive to open the fixture.'
        exit 2
    }
    Start-Process -FilePath 'powershell.exe' -ArgumentList @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', ('"{0}"' -f $fixture)
    )
}
