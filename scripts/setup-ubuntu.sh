#!/usr/bin/env bash
# Non-root (no sudo required) setup for AegisAI on Ubuntu 22.04+ College Server
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== AegisAI Ubuntu Non-Root Server Setup ==="

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 not found. Ask server admin to install python3 and python3-venv."
  exit 1
fi
python3 --version

# 1. Create virtual environment (or fallback to --user pip if python3-venv missing without sudo)
PY_BIN=""
if python3 -m venv .venv >/dev/null 2>&1 && [ -x ".venv/bin/python" ]; then
  PY_BIN="$ROOT_DIR/.venv/bin/python"
  echo "[OK] Created Python virtualenv at .venv"
else
  rm -rf .venv
  echo "[WARN] python3-venv unavailable without sudo; falling back to python3 --user packages."
  PY_BIN="$(command -v python3)"
fi

if ! "$PY_BIN" -m pip --version >/dev/null 2>&1; then
  echo "[INFO] Bootstrapping pip..."
  "$PY_BIN" -m ensurepip --user >/dev/null 2>&1 || true
fi

if [ "$PY_BIN" = "$ROOT_DIR/.venv/bin/python" ]; then
  "$PY_BIN" -m pip install --upgrade pip
  "$PY_BIN" -m pip install -r backend/requirements.txt
else
  "$PY_BIN" -m pip install --user --upgrade pip
  "$PY_BIN" -m pip install --user -r backend/requirements.txt
fi

# 2. Generate .env automatically reading MPTC config.php if .env doesn't exist
if [ ! -f ".env" ]; then
  cp .env.example .env
  "$PY_BIN" - <<'PYEOF'
from pathlib import Path
import re, sys
sys.path.insert(0, "backend")
from app.core.config import parse_mptc_php_config

def set_env_key(text: str, key: str, val: str) -> str:
    return re.sub(rf"^{re.escape(key)}=.*$", lambda _: f"{key}={val}", text, count=1, flags=re.M)

candidates = [
    Path("/var/www/html/mptcadmn/mptc-main-project"),
    Path.cwd().parent / "mptc-main-project",
    Path.cwd().parent / "mptc-project",
]
mptc_dir = next((p for p in candidates if p.is_dir()), None)
cfg = parse_mptc_php_config(mptc_dir)
env_path = Path(".env")
text = env_path.read_text(encoding="utf-8")

if mptc_dir:
    text = set_env_key(text, "MPTC_PROJECT_PATH", str(mptc_dir))
if cfg:
    if cfg.get("DB_HOST"):
        text = set_env_key(text, "MYSQL_HOST", cfg["DB_HOST"])
    if cfg.get("DB_PORT"):
        text = set_env_key(text, "MYSQL_PORT", cfg["DB_PORT"])
    if cfg.get("DB_USER"):
        text = set_env_key(text, "MYSQL_USER", cfg["DB_USER"])
    if "DB_PASS" in cfg:
        text = set_env_key(text, "MYSQL_PASSWORD", cfg["DB_PASS"])
    if cfg.get("DB_NAME"):
        text = set_env_key(text, "MPTC_MYSQL_DATABASE", cfg["DB_NAME"])
    print(f"[OK] Auto-detected MySQL settings from {mptc_dir}/admin/includes/config.php (DB={cfg.get('DB_NAME')}, user={cfg.get('DB_USER')})")

env_path.write_text(text, encoding="utf-8")
PYEOF
  echo "[OK] Created .env"
fi

# 3. Ensure MySQL database exists (fallback to mptcadmn if non-root lacks CREATE DATABASE right)
"$PY_BIN" - <<'PYEOF'
import pymysql, re, sys
from pathlib import Path
sys.path.insert(0, "backend")
from app.core.config import get_settings

s = get_settings()
try:
    conn = pymysql.connect(host=s.mysql_host, port=s.mysql_port, user=s.mysql_user, password=s.mysql_password, autocommit=True)
    with conn.cursor() as cur:
        try:
            cur.execute(f"CREATE DATABASE IF NOT EXISTS `{s.mysql_database}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
            print(f"[OK] MySQL database '{s.mysql_database}' ready.")
        except Exception as exc:
            fallback_db = str(s.effective_mptc_mysql_config["database"])
            print(f"[WARN] Cannot create '{s.mysql_database}' ({exc}); switching AegisAI to share '{fallback_db}'.")
            txt = Path(".env").read_text(encoding="utf-8")
            txt = re.sub(r"^MYSQL_DATABASE=.*$", lambda _: f"MYSQL_DATABASE={fallback_db}", txt, count=1, flags=re.M)
            Path(".env").write_text(txt, encoding="utf-8")
    conn.close()
except Exception as exc:
    print(f"[WARN] Could not test MySQL automatically ({exc}). Verify MYSQL_USER/MYSQL_PASSWORD in .env.")
PYEOF

# 4. Train AI models natively on server Python/scikit-learn
echo "Training AI models (phishing, intrusion, log anomaly)..."
(cd backend && "$PY_BIN" -m app.ml.train_models)

if [ ! -f "frontend/dist/index.html" ]; then
  echo "[WARN] frontend/dist/index.html missing; run npm run build on a Windows/Node 18+ PC and push."
else
  echo "[OK] Prebuilt React web UI ready in frontend/dist/ (no Node build needed on Ubuntu)."
fi

LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
echo ""
echo "=== Setup Complete ==="
echo "Start AegisAI continuously in background (stays alive after SSH logout):"
echo "  ./scripts/start-ubuntu.sh --bg"
echo ""
if [ -n "$LAN_IP" ]; then
  echo "Open from Windows Lab PC browsers : http://$LAN_IP:8000"
  echo "Enter in Android/iPhone SOC App   : http://$LAN_IP:8000"
fi
echo "Default Admin Login  : admin / Admin@123"
echo "Default Analyst Login: analyst / Analyst@123"
