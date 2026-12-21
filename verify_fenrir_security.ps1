# FENRIR — Asama K Guvenli Windows Dogrulama Scripti (commit/push yapmaz)
# Kullanim: PowerShell icinde .\verify_fenrir_security.ps1
$ErrorActionPreference = "Stop"
$ReportPath = "fenrir_security_report.txt"
"FENRIR Security Verification Report - $(Get-Date -Format o)" | Out-File -FilePath $ReportPath -Encoding utf8

function Log-Step($msg) {
    Write-Host $msg -ForegroundColor Cyan
    $msg | Out-File -FilePath $ReportPath -Append -Encoding utf8
}

Log-Step "=== 1/8 Rust ve Cargo Kontrolu ==="
(rustc --version) | Tee-Object -FilePath $ReportPath -Append
(cargo --version) | Tee-Object -FilePath $ReportPath -Append
(node --version) | Tee-Object -FilePath $ReportPath -Append

Log-Step "=== 2/8 Workspace Unit ve Regression Testleri (gercek crate isimleri) ==="
Push-Location "rust"
try {
    cargo test -p fenrir-runtime 2>&1 | Tee-Object -FilePath "..\$ReportPath" -Append
    cargo test -p openjarvis-security 2>&1 | Tee-Object -FilePath "..\$ReportPath" -Append
    cargo test -p openjarvis-tools 2>&1 | Tee-Object -FilePath "..\$ReportPath" -Append
    cargo test -p openjarvis-mcp 2>&1 | Tee-Object -FilePath "..\$ReportPath" -Append
} finally {
    Pop-Location
}

Log-Step "=== 3/8 Auth, Rol, Replay, Receipt, Emergency Stop ve MCP Filtreli Testler ==="
Push-Location "rust"
try {
    cargo test -p fenrir-runtime auth::tests 2>&1 | Tee-Object -FilePath "..\$ReportPath" -Append
    cargo test -p fenrir-runtime stage_3_6_tests 2>&1 | Tee-Object -FilePath "..\$ReportPath" -Append
    cargo test -p fenrir-runtime s361_ 2>&1 | Tee-Object -FilePath "..\$ReportPath" -Append
} finally {
    Pop-Location
}

Log-Step "=== 4/8 Tauri Backend Cargo Check ==="
Push-Location "frontend\src-tauri"
try {
    cargo check 2>&1 | Tee-Object -FilePath "..\..\$ReportPath" -Append
} finally {
    Pop-Location
}

Log-Step "=== 5/8 Windows Target Kontrolu ==="
$installedTargets = rustup target list --installed
$installedTargets | Tee-Object -FilePath $ReportPath -Append

Log-Step "=== 6/8 Frontend Testleri ve Production Build ==="
Push-Location "frontend"
try {
    npm test -- --run 2>&1 | Tee-Object -FilePath "..\$ReportPath" -Append
    npm run build:tauri 2>&1 | Tee-Object -FilePath "..\$ReportPath" -Append
} finally {
    Pop-Location
}

Log-Step "=== 7/8 Tauri CSP JSON Kontrolu ==="
$cfg = Get-Content "frontend\src-tauri\tauri.conf.json" -Raw | ConvertFrom-Json
$csp = $cfg.app.security.csp
"CSP: $csp" | Tee-Object -FilePath $ReportPath -Append
if ($csp -match "script-src[^;]*'unsafe-inline'") {
    throw "CSP script-src icinde unsafe-inline bulundu!"
}

Log-Step "=== 8/8 Freefall v0.3.0 Referans ve MIT Lisans Kontrolu ==="
if (Test-Path "THIRD_PARTY_LICENSES\FREEFALL-MIT.txt") {
    "FREEFALL-MIT.txt: OK" | Tee-Object -FilePath $ReportPath -Append
} else {
    "FREEFALL-MIT.txt: EKSIK" | Tee-Object -FilePath $ReportPath -Append
}
"Pinned Freefall commit: 67d375713405aab12cea4bc5eadab121d822af71 (v0.3.0)" | Tee-Object -FilePath $ReportPath -Append
"NOT: Gercek Freefall E2E ve yerel biyometrik provider testleri ayri calistirilmalidir." | Tee-Object -FilePath $ReportPath -Append
Write-Host "Rapor olusturuldu: $ReportPath" -ForegroundColor Green
