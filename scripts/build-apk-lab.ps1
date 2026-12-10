$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$MobileDir = Join-Path $Root "mobile"

if (!(Get-Command flutter -ErrorAction SilentlyContinue)) {
    Write-Error "Flutter SDK not found in PATH. Install Flutter and Android SDK on this Windows Lab PC first."
}

Write-Host "=== Building AegisAI Mobile SOC APK (College Windows Lab PC) ===" -ForegroundColor Cyan
Set-Location $MobileDir

flutter pub get
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

flutter analyze
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

flutter build apk --release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$ApkPath = Join-Path $MobileDir "build\app\outputs\flutter-apk\app-release.apk"
Write-Host ""
Write-Host "[OK] Release APK built cleanly:" -ForegroundColor Green
Write-Host "  $ApkPath" -ForegroundColor Yellow
Write-Host ""
Write-Host "Install to connected Android phone over USB:"
Write-Host "  adb install -r `"$ApkPath`""
Write-Host "Then set Server Address in the app to http://<UBUNTU-SERVER-IP>:8000"
