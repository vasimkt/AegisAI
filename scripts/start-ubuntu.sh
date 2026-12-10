#!/usr/bin/env bash
# Non-root start/stop script for AegisAI on Ubuntu Linux
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PID_FILE="$ROOT_DIR/aegisai.pid"
LOG_FILE="$ROOT_DIR/aegisai.log"
PORT="${PORT:-8000}"

if [ -x "$ROOT_DIR/.venv/bin/python" ]; then
  PY_BIN="$ROOT_DIR/.venv/bin/python"
else
  PY_BIN="$(command -v python3)"
fi

if [ "${1:-}" = "--stop" ]; then
  if [ -f "$PID_FILE" ]; then
    PID="$(cat "$PID_FILE")"
    if kill -0 "$PID" >/dev/null 2>&1; then
      kill "$PID"
      echo "Stopped AegisAI (PID $PID)."
    fi
    rm -f "$PID_FILE"
  else
    echo "No PID file found at $PID_FILE."
  fi
  exit 0
fi

LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo "127.0.0.1")"
echo "=== AegisAI Integrated MPTC SOC Server ==="
echo "Web & Mobile API URL : http://$LAN_IP:$PORT"
echo "Local Loopback       : http://127.0.0.1:$PORT"
echo "Default Admin        : admin / Admin@123"
echo "Default Analyst      : analyst / Analyst@123"

cd "$ROOT_DIR/backend"
if [ "${1:-}" = "--bg" ]; then
  if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" >/dev/null 2>&1; then
    echo "AegisAI is already running (PID $(cat "$PID_FILE")). Stop with: ./scripts/start-ubuntu.sh --stop"
    exit 0
  fi
  nohup "$PY_BIN" -m uvicorn app.main:app --host 0.0.0.0 --port "$PORT" >"$LOG_FILE" 2>&1 &
  echo $! >"$PID_FILE"
  echo "[OK] Started in background (PID $(cat "$PID_FILE"))."
  echo "View live logs: tail -f $LOG_FILE"
else
  exec "$PY_BIN" -m uvicorn app.main:app --host 0.0.0.0 --port "$PORT"
fi
