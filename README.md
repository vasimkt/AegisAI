# AegisAI — Integrated MPTC Cyber Defence, Log Correlation & Mobile SOC Platform

All-in-one AI cyber defence platform combining **phishing/domain verification**, **network intrusion detection**, **abnormal log analysis**, **cross-module incident correlation**, and a **read-only MPTC College Website Watchdog** with a **React Web Dashboard** and a **Flutter iOS + Android SOC Mobile App**.

> **Zero Changes to College Website:** AegisAI monitors your MPTC college website (`mptc-main-project` on Ubuntu or `mptc-project` on Windows XAMPP) strictly externally and read-only (`data/audit_log.json.php`, `data/rate_limits.json.php`, `data/users.json.php`, MySQL `mptcadmn`/`mptc_vadakara`, Apache HTTP logs, file permissions, and SHA-256 PHP file checksums) without editing a single website file.

## Default Demo Accounts
| Role | Username | Password | Web Access | Mobile SOC App |
| :--- | :--- | :--- | :--- | :--- |
| Administrator | `admin` | `Admin@123` | `/admin` (MPTC Watchdog, Rules, Sources, Users, Reports, Audit) | Allowed |
| Security Analyst | `analyst` | `Analyst@123` | `/analyst` (MPTC Monitor, Incidents, Alerts, Logs, Intrusions) | Allowed |
| Standard User | `user` | `User@123` | `/user` (Phishing URL/Email Checker) | Blocked (Ops only) |

---

## Option A — College Ubuntu Server Setup (Non-Root `mptcadmn`, No `sudo` Required)
Tested for **Ubuntu 22.04 LTS**, Apache 2.4 (`PHP 8.4`), MySQL 8.0 (`mptcadmn`), even where system Node (`v12`) is old (the compiled React UI is already bundled in `frontend/dist/`!).

1. **Clone `AegisAI` over SSH:**
   ```bash
   cd /var/www/html/mptcadmn   # or cd ~
   git clone <YOUR_GITHUB_REPO_URL> AegisAI
   cd AegisAI
   ```
2. **Run one-command non-root setup:**
   It auto-reads MySQL credentials & `mptcadmn` DB from `/var/www/html/mptcadmn/mptc-main-project/admin/includes/config.php`, sets up Python packages, creates/checks the `aegis_ai` DB, and trains all 3 `scikit-learn` models:
   ```bash
   ./scripts/setup-ubuntu.sh
   ```
3. **Start AegisAI continuously in the background (stays alive after closing SSH):**
   ```bash
   ./scripts/start-ubuntu.sh --bg
   ```
   * View logs: `tail -f aegisai.log`
   * Stop server: `./scripts/start-ubuntu.sh --stop`
4. **Open from any Windows Lab PC browser:** `http://<UBUNTU-SERVER-IP>:8000`
5. *(Optional, requires server admin `sudo` once):* If AegisAI Security Advisor warns about world-writable `777` permissions or unreadable `/var/log/apache2`, ask the server admin to run:
   ```bash
   sudo chown -R mptcadmn:www-data /var/www/html/mptcadmn/mptc-main-project/data /var/www/html/mptcadmn/mptc-main-project/uploads
   sudo chmod -R 770 /var/www/html/mptcadmn/mptc-main-project/data /var/www/html/mptcadmn/mptc-main-project/uploads
   sudo chmod 640 /var/www/html/mptcadmn/mptc-main-project/admin/includes/config.php
   sudo usermod -aG adm mptcadmn
   ```

---

## Option B — Separate Windows Lab Computer Setup (Local Testing & Building Android APK)
1. **Run local Windows backend + web monitor (XAMPP):**
   ```powershell
   git clone <YOUR_GITHUB_REPO_URL> AegisAI
   cd AegisAI
   .\scripts\setup-lab.ps1
   .\scripts\start-aegisai.ps1
   ```
2. **Build portable Android APK on a Windows Lab PC (without Smart App Control blocking Flutter) or GitHub Actions:**
   * **On Windows Lab PC:**
     ```powershell
     .\scripts\build-apk-lab.ps1
     ```
   * **Via GitHub Actions (automatic on push to `main`, or trigger under Actions -> *Build AegisAI Android APK*):** download `aegisai-mobile-apk` (`app-release.apk`), then drag-drop it onto Android Emulator or run `adb install -r path\to\app-release.apk`.
   Install `mobile\build\app\outputs\flutter-apk\app-release.apk` onto any Android phone (`adb install -r ...` or file transfer), tap **Change** on the Server Address card, and enter `http://<UBUNTU-SERVER-IP>:8000` (or `http://10.0.2.2:8000` inside Android Emulator).
3. **iOS / iPhone:** Open `mobile/` in Xcode on macOS, build/run onto an iPhone or Simulator, and point Server Address to `http://<UBUNTU-SERVER-IP>:8000`.

## Automated Tests
```powershell
cd backend
..\.venv\Scripts\python.exe -m pytest -v
```
