$ErrorActionPreference = "Stop"

# Cross-Compiles the Go userspace WireGuard daemon for Samsung Tizen TVs (ARMv7 & ARM64)
$root = Split-Path -Parent $PSScriptRoot
$daemonDir = Join-Path $root "daemon"
$distDir = Join-Path $root "dist"
$resDir = Join-Path $root "tizen-net\shared\res"

New-Item -ItemType Directory -Force -Path $distDir | Out-Null
New-Item -ItemType Directory -Force -Path $resDir | Out-Null

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    Write-Error "Go ist lokal nicht installiert. Nutze stattdessen den GitHub-Actions-Workflow (.github/workflows/build.yml) oder installiere Go 1.22+."
}

Push-Location $daemonDir
try {
    Write-Host "Prüfe Go-Module und führe Unit-Tests aus..." -ForegroundColor Cyan
    go mod tidy
    go test ./...

    Write-Host "Baue ARMv7 (Tizen 5–8 Standard)..." -ForegroundColor Cyan
    $env:CGO_ENABLED = "0"
    $env:GOOS = "linux"
    $env:GOARCH = "arm"
    $env:GOARM = "7"
    go build -trimpath -ldflags="-s -w" -o (Join-Path $distDir "wg-tizen-daemon-armv7") .

    Copy-Item -Force (Join-Path $distDir "wg-tizen-daemon-armv7") (Join-Path $resDir "wg-tizen-daemon")

    Write-Host "Baue ARM64 (neuere TVs, optional)..." -ForegroundColor Cyan
    $env:GOARCH = "arm64"
    Remove-Item Env:GOARM -ErrorAction SilentlyContinue
    go build -trimpath -ldflags="-s -w" -o (Join-Path $distDir "wg-tizen-daemon-arm64") .

    Write-Host "Fertig! Artefakte liegen in dist/ und tizen-net/shared/res/wg-tizen-daemon." -ForegroundColor Green
} finally {
    Pop-Location
}
