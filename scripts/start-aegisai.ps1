$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Py = Join-Path $Root ".venv\Scripts\python.exe"

if (!(Test-Path $Py)) {
    Write-Error "Virtual environment missing. Run .\scripts\setup-lab.ps1 first."
}

$lanIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.PrefixOrigin -in @('Dhcp','Manual') } |
    Select-Object -First 1 -ExpandProperty IPAddress)

Write-Host "=== Starting AegisAI Integrated MPTC SOC Server ===" -ForegroundColor Cyan
Write-Host "Local Web UI   : http://127.0.0.1:8000"
Write-Host "Android Emu UI : http://10.0.2.2:8000"
if ($lanIp) {
    Write-Host "College LAN/iOS: http://$lanIp`:8000" -ForegroundColor Green
}
Write-Host "Default Admin  : admin / Admin@123"
Write-Host "Default Analyst: analyst / Analyst@123"
Write-Host ""

Set-Location (Join-Path $Root "backend")
& $Py -m uvicorn app.main:app --host 0.0.0.0 --port 8000
