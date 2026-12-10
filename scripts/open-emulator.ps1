$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$EmuExe = "C:\AndroidSdk\emulator\emulator.exe"
$AdbExe = "C:\AndroidSdk\platform-tools\adb.exe"
$AvdName = "Medium_Phone_API_37.0"

if (!(Test-Path $EmuExe)) { $EmuExe = "$env:LOCALAPPDATA\Android\Sdk\emulator\emulator.exe" }
if (!(Test-Path $AdbExe)) { $AdbExe = "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe" }

Write-Host "=== Launching Standalone Android Emulator (No Android Studio Needed) ===" -ForegroundColor Cyan

$running = Get-Process -Name "qemu-system-x86_64" -ErrorAction SilentlyContinue
if (-not $running) {
    Start-Process -FilePath $EmuExe -ArgumentList "-avd", $AvdName, "-no-snapshot-load"
    Write-Host "Booting $AvdName..."
} else {
    Write-Host "Emulator process already running (PID $($running[0].Id))."
}

& $AdbExe wait-for-device
for ($i = 0; $i -lt 25; $i++) {
    $boot = (& $AdbExe shell getprop sys.boot_completed 2>$null).Trim()
    if ($boot -eq "1") { break }
    Start-Sleep -Seconds 1
}

Add-Type @"
using System;
using System.Runtime.InteropServices;
public class EmuWin {
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr hWnd, int X, int Y, int W, int H, bool repaint);
}
"@
$p = Get-Process | Where-Object { $_.MainWindowTitle -like "*Android Emulator*" } | Select-Object -First 1
if ($p -and $p.MainWindowHandle -ne 0) {
    [EmuWin]::MoveWindow($p.MainWindowHandle, 40, 30, 420, 760, $true) | Out-Null
    Write-Host "[OK] Emulator centered at (40, 30) 420x760." -ForegroundColor Green
}

# Auto-install AegisAI APK if present locally or in Downloads
$apkCandidates = @(
    (Join-Path $Root "mobile\build\app\outputs\flutter-apk\app-release.apk"),
    (Join-Path $env:USERPROFILE "Downloads\app-release.apk"),
    (Join-Path $env:USERPROFILE "Downloads\aegisai-mobile-apk\app-release.apk")
)
$apk = $apkCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($apk) {
    Write-Host "Installing AegisAI APK from $apk..." -ForegroundColor Cyan
    & $AdbExe install -r $apk
    & $AdbExe shell monkey -p edu.mptc.aegis.aegisai_mobile -c android.intent.category.LAUNCHER 1 2>$null | Out-Null
    Write-Host "[OK] AegisAI SOC launched! Server URL: http://10.0.2.2:8000" -ForegroundColor Green
} else {
    Write-Host "Emulator ready! Place app-release.apk in Downloads (from GitHub Actions) and re-run this script, or open Chrome in Android at http://10.0.2.2:8000." -ForegroundColor Yellow
}
