param(
    [switch]$SkipFlutter
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "=== AegisAI College Lab Portable Setup ===" -ForegroundColor Cyan

if (!(Test-Path ".env") -and (Test-Path ".env.example")) {
    Copy-Item ".env.example" ".env"
    Write-Host "[OK] Created .env from .env.example"
}

if (!(Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating Python virtual environment..."
    python -m venv .venv
}

Write-Host "Installing backend Python packages..."
& ".\.venv\Scripts\python.exe" -m pip install --upgrade pip
& ".\.venv\Scripts\python.exe" -m pip install -r backend\requirements.txt

Write-Host "Training AI models (phishing, intrusion, log anomaly)..."
Push-Location backend
& "..\.venv\Scripts\python.exe" -m app.ml.train_models
Pop-Location

if (Get-Command npm -ErrorAction SilentlyContinue) {
    Write-Host "Building React web dashboard..."
    Push-Location frontend
    if (!(Test-Path "node_modules")) { npm install }
    npm run build
    Pop-Location
}

if (-not $SkipFlutter -and (Test-Path "mobile\pubspec.yaml") -and (Get-Command flutter -ErrorAction SilentlyContinue)) {
    Write-Host "Fetching Flutter mobile packages..."
    Push-Location mobile
    flutter pub get
    Pop-Location
}

$lanIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.PrefixOrigin -in @('Dhcp','Manual') } |
    Select-Object -First 1 -ExpandProperty IPAddress)

Write-Host ""
Write-Host "Setup complete!" -ForegroundColor Green
Write-Host "Next steps:"
Write-Host "  1. Start XAMPP MySQL (and Apache if hosting mptc-project)."
Write-Host "  2. Run: .\scripts\start-aegisai.ps1"
if ($lanIp) {
    Write-Host "  3. In the Flutter Mobile App Server URL box, enter: http://$lanIp`:8000" -ForegroundColor Yellow
}
