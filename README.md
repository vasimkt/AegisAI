# AegisAI — Integrated MPTC Cyber Defence, Log Correlation & Mobile SOC Platform

All-in-one AI cyber defence platform combining **phishing/domain verification**, **network intrusion detection**, **abnormal log analysis**, **cross-module incident correlation**, and a **read-only MPTC College Website Watchdog** with a **React Web Dashboard** and a **Flutter iOS + Android SOC Mobile App**.

> **Zero Changes to College Website:** AegisAI monitors your MPTC college website (`mptc-project`) strictly externally and read-only (`data/audit_log.json.php`, `data/rate_limits.json.php`, `mptc_vadakara` MySQL, Apache `access.log`, and SHA-256 PHP file checksums) without editing a single website file.

## Architecture & Tech Stack
- **Mobile App (Android + iOS):** Flutter (`mobile/`) — Admin & Security Analyst live alerts, MPTC watchdog monitor, security advisor checklist, correlated incident timeline & controls, with configurable College Lab Server URL.
- **Web Frontend:** React 19, React Router, Tailwind CSS v4, Lucide Icons (`frontend/`).
- **Backend API & Watchdog:** Python 3.13, FastAPI, SQLAlchemy 2.0, PyMySQL (`backend/`).
- **AI / ML Models (`scikit-learn`):**
  1. `phishing_model.joblib` — Lexical RandomForest + Char-Ngram TF-IDF LogisticRegression
  2. `intrusion_model.joblib` — ColumnTransformer + RandomForestClassifier (`Normal`, `DoS`, `Probe / Port Scan`, `Brute Force`, `Privilege Escalation`)
  3. `log_anomaly_model.joblib` — RandomForestClassifier + IsolationForest outlier detector
- **Database:** MySQL (`database/schema.sql`, database `aegis_ai`).
- **Security:** `bcrypt` password hashing, JWT (`PyJWT` HS256), strict per-role isolation (`admin`, `analyst`, `user` on Web; strictly `admin` + `analyst` on Mobile SOC App), immutable `audit_logs`.

## Default Demo Accounts
| Role | Username | Password | Web Access | Mobile SOC App |
| :--- | :--- | :--- | :--- | :--- |
| Administrator | `admin` | `Admin@123` | `/admin` (Sources, Users, Rules, Reports, Audit, MPTC Watchdog) | Allowed (Full Alerts, MPTC Monitor, Rules, Reports, Audit) |
| Security Analyst | `analyst` | `Analyst@123` | `/analyst` (Incidents, Alerts, Logs, Intrusions, MPTC Monitor) | Allowed (Live Alerts, MPTC Watchdog, Incidents & Logs) |
| Standard User | `user` | `User@123` | `/user` (Phishing URL/Email Checker) | Blocked (Security Ops roles only) |

## College Lab Portable Setup (Git / GitHub -> New Lab PC)
1. **Clone `AegisAI` beside `mptc-project`** (e.g. `Documents\AegisAI` next to `Documents\mptc-project`, or `C:\xampp\htdocs\AegisAI` next to `C:\xampp\htdocs\mptc-project`):
   ```powershell
   git clone <YOUR_GITHUB_REPO_URL> AegisAI
   cd AegisAI
   ```
   AegisAI automatically detects sibling/XAMPP MPTC folders, MySQL, and Apache logs (override any path in `.env` if needed).
2. **One-command setup (creates `.venv`, installs dependencies, trains AI models, builds React UI, fetches Flutter packages, prints College LAN IP):**
   ```powershell
   .\scripts\setup-lab.ps1
   ```
3. **Start XAMPP MySQL** (and Apache if serving `mptc-project`), then start AegisAI for LAN + Mobile access:
   ```powershell
   .\scripts\start-aegisai.ps1
   ```

## Running the Flutter App (Android + iOS)
```powershell
cd mobile
flutter pub get
# Run on Android Emulator / USB phone (set Server URL to http://10.0.2.2:8000 on Emulator or http://<LAB-PC-LAN-IP>:8000 on real phone):
flutter run
# Build portable Android APK to install on any Android phone:
flutter build apk --release
```
- **iPhone / iOS:** Open `mobile/` in Xcode on macOS (or connect via Apple Developer / Simulator) and run `flutter run` or `flutter build ios`, then enter `http://<LAB-PC-LAN-IP>:8000` in the app's Server URL screen while on the same College Lab Wi-Fi.

## Automated Tests
```powershell
cd backend
..\.venv\Scripts\python.exe -m pytest -v
```
