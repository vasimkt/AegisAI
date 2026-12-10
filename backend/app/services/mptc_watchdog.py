import hashlib
import http.client
import json
import os
import re
import stat
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import pymysql
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.database import get_mptc_connection
from app.db.models import (
    Alert,
    Incident,
    LogSource,
    MonitorState,
    RawLog,
    SecurityAdvisory,
    User,
    WebsiteFileBaseline,
)
from app.ml.predictors import predict_intrusion, predict_log_anomaly, predict_phishing
from app.services.audit import record_audit
from app.services.correlation import correlate_and_store_detection


_SCAN_LOCK = threading.Lock()

SENSITIVE_AUDIT_EVENTS = {
    "LOGIN_FAILED",
    "LOGIN_LOCKOUT",
    "SESSION_UA_MISMATCH",
    "LOGIN_BLOCKED_INACTIVE",
    "PASSWORD_RESET",
    "FACULTY_TOGGLED",
    "COHORT_PROMOTED",
    "ADMIN_CREATED",
}

APACHE_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})\s+(?P<size>\S+)'
)

WEB_ATTACK_RULES: List[Tuple[str, re.Pattern[str], int]] = [
    ("SQL Injection Probe", re.compile(r"(union(?:\s|%20|\+)+select|(\%27|')(\s|%20|\+)*or(\s|%20|\+)*1=1|sleep\(|benchmark\(|information_schema)", re.I), 88),
    ("XSS Injection Attempt", re.compile(r"(<script|%3cscript|javascript:|onerror=|onload=)", re.I), 78),
    ("Path Traversal / LFI", re.compile(r"(\.\./|\.\.\\|/etc/passwd|boot\.ini|win\.ini)", re.I), 84),
    ("Sensitive File Probe", re.compile(r"(/data/.*\.json\.php|/\.env|/\.git|admin/includes/config\.php|wp-login\.php|xmlrpc\.php)", re.I), 74),
]

UPLOAD_DANGEROUS_EXTS = {".php", ".phtml", ".php3", ".php4", ".php5", ".phar", ".sh", ".bat", ".exe", ".py", ".pl", ".cgi"}


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _get_state(db: Session, key: str, default: Any) -> Any:
    row = db.query(MonitorState).filter(MonitorState.state_key == key).first()
    return row.state_value if row else default


def _set_state(db: Session, key: str, value: Any) -> None:
    row = db.query(MonitorState).filter(MonitorState.state_key == key).first()
    if row:
        row.state_value = value
    else:
        db.add(MonitorState(state_key=key, state_value=value))


def _ensure_mptc_sources(db: Session) -> Tuple[Optional[int], Optional[int]]:
    auth_src = db.query(LogSource).filter(LogSource.name == "MPTC College Portal & Audit Stream").first()
    if not auth_src:
        auth_src = LogSource(
            name="MPTC College Portal & Audit Stream",
            source_type="auth",
            host_or_ip="127.0.0.1/mptc-project",
            ingest_protocol="File Watchdog (RO)",
            description="Continuous read-only feed from MPTC data/audit_log.json.php and rate_limits.json.php",
            status="active",
        )
        db.add(auth_src)
        db.flush()

    web_src = db.query(LogSource).filter(LogSource.name == "MPTC Apache HTTP & DB Watchdog").first()
    if not web_src:
        web_src = LogSource(
            name="MPTC Apache HTTP & DB Watchdog",
            source_type="web_proxy",
            host_or_ip="127.0.0.1:80/3306",
            ingest_protocol="Log Tail + SQL RO",
            description="XAMPP Apache HTTP attack tailer, mptc_vadakara MySQL monitor, & file integrity check",
            status="active",
        )
        db.add(web_src)
        db.flush()

    return auth_src.id, web_src.id


def _bump_source(db: Session, source_id: Optional[int], count: int) -> None:
    if not source_id or count <= 0:
        return
    src = db.query(LogSource).filter(LogSource.id == source_id).first()
    if src:
        src.events_ingested = int(src.events_ingested or 0) + count
        src.last_event_at = utc_now()


def _read_php_guarded_json(file_path: Path) -> Optional[Dict[str, Any]]:
    if not file_path.is_file():
        return None
    try:
        raw = file_path.read_text(encoding="utf-8", errors="ignore")
        if raw.lstrip().startswith("<?php"):
            lines = raw.splitlines()
            raw = "\n".join(lines[1:])
        raw = raw.strip()
        if not raw:
            return None
        return json.loads(raw)
    except Exception:
        return None


def _hash_event(ev: Dict[str, Any]) -> str:
    payload = f"{ev.get('time', '')}|{ev.get('event', '')}|{ev.get('actor', '')}|{ev.get('ip', '')}|{ev.get('details', '')}"
    return hashlib.sha1(payload.encode("utf-8", errors="ignore")).hexdigest()


def _scan_mptc_audit_and_rate_limits(db: Session, mptc_path: Optional[Path], source_id: Optional[int]) -> Dict[str, Any]:
    summary = {"new_audit_events": 0, "active_lockouts": 0, "alerts_raised": 0}
    if not mptc_path:
        return summary

    audit_file = mptc_path / "data" / "audit_log.json.php"
    rate_file = mptc_path / "data" / "rate_limits.json.php"

    # Build quick lookup from active rate limit buckets
    bucket_attempts: Dict[str, int] = {}
    rate_data = _read_php_guarded_json(rate_file)
    if rate_data and isinstance(rate_data.get("buckets"), dict):
        now_ts = int(datetime.now(timezone.utc).timestamp())
        seen_buckets: Dict[str, str] = dict(_get_state(db, "mptc_seen_buckets", {}) or {})
        for bkey, bval in rate_data["buckets"].items():
            attempts = int(bval.get("attempts", 0) or 0)
            locked_until = int(bval.get("locked_until", 0) or 0)
            ident = str(bval.get("identifier", "unknown"))
            role = str(bval.get("role", "portal"))
            ip = str(bval.get("ip", "127.0.0.1"))
            bucket_attempts[ident.lower()] = max(bucket_attempts.get(ident.lower(), 0), attempts)

            is_locked = locked_until > now_ts
            if is_locked:
                summary["active_lockouts"] += 1

            if is_locked or attempts >= 3:
                sig = f"{attempts}:{locked_until}"
                if seen_buckets.get(bkey) != sig:
                    seen_buckets[bkey] = sig
                    pred = predict_log_anomaly({
                        "failed_login_streak": max(attempts, 5 if is_locked else attempts),
                        "hour_of_day": utc_now().hour,
                        "geo_velocity_kmh": 0.0,
                        "sudo_attempts": 1 if role == "admin" else 0,
                        "message": f"MPTC {role} portal brute force against {ident} ({attempts} attempts)",
                        "bytes_out_mb": 1.0,
                        "is_new_device": 1,
                        "error_rate_5m": 0.85 if is_locked else 0.55,
                    })
                    risk = max(int(pred["risk_score"]), 84 if is_locked else 64)
                    raw = RawLog(
                        source_id=source_id,
                        actor_user=ident[:120],
                        device_name="mptc-web-portal",
                        source_ip=ip[:64],
                        dest_ip="127.0.0.1",
                        event_type="mptc_rate_limit",
                        log_level="CRITICAL" if is_locked else "WARN",
                        message=f"MPTC {role} login brute-force watch: {ident} ({attempts} failed attempts, locked={is_locked})",
                        payload_json={"role": role, "attempts": attempts, "locked": is_locked},
                    )
                    db.add(raw)
                    db.flush()
                    _, _ = correlate_and_store_detection(
                        db,
                        module_name="log_anomaly",
                        attack_type="Brute Force / Account Lockout" if is_locked else "Login Burst",
                        risk_score=risk,
                        confidence=max(int(pred["confidence"]), 88),
                        title=f"MPTC {role} login brute-force ({ident})" if not is_locked else f"MPTC account LOCKED ({ident})",
                        short_reason="; ".join(pred["reasons"][:2]) or f"{attempts} failed login attempts on MPTC {role} portal.",
                        actor_user=ident,
                        device_name="mptc-web-portal",
                        source_ip=ip,
                        evidence={"role": role, "attempts": attempts, "locked": is_locked},
                        source_id=source_id,
                        raw_log_id=raw.id,
                    )
                    summary["alerts_raised"] += 1
        _set_state(db, "mptc_seen_buckets", dict(list(seen_buckets.items())[-200:]))

    audit_data = _read_php_guarded_json(audit_file)
    if audit_data and isinstance(audit_data.get("events"), list):
        seen_hashes: List[str] = list(_get_state(db, "mptc_seen_audit", []) or [])
        seen_set = set(seen_hashes)
        events = list(audit_data["events"])
        is_first_seed = len(seen_hashes) == 0

        # Newest is at index 0 in MPTC audit log; inspect oldest-to-newest
        ordered = list(reversed(events))
        if is_first_seed and len(ordered) > 12:
            for old_ev in ordered[:-12]:
                h_old = _hash_event(old_ev)
                if h_old not in seen_set:
                    seen_hashes.append(h_old)
                    seen_set.add(h_old)
            ordered = ordered[-12:]

        for ev in ordered:
            ev_hash = _hash_event(ev)
            if ev_hash in seen_set:
                continue
            seen_hashes.append(ev_hash)
            seen_set.add(ev_hash)
            summary["new_audit_events"] += 1

            ev_name = str(ev.get("event", "PORTAL_EVENT"))
            actor = str(ev.get("actor", "unknown")) or "unknown"
            ip = str(ev.get("ip", "127.0.0.1")) or "127.0.0.1"
            details = str(ev.get("details", ""))

            hour = utc_now().hour
            try:
                if ev.get("time"):
                    hour = datetime.fromisoformat(str(ev["time"])).hour
            except Exception:
                pass

            streak = bucket_attempts.get(actor.lower(), 0)
            if ev_name == "LOGIN_FAILED":
                streak = max(streak, 3)
            elif ev_name == "LOGIN_LOCKOUT":
                streak = max(streak, 6)

            is_sensitive = ev_name in SENSITIVE_AUDIT_EVENTS or "LOCK" in ev_name or "FAIL" in ev_name
            log_level = "WARN" if is_sensitive else "INFO"
            if ev_name in ("LOGIN_LOCKOUT", "SESSION_UA_MISMATCH"):
                log_level = "CRITICAL"

            raw = RawLog(
                source_id=source_id,
                actor_user=actor[:120],
                device_name="mptc-web-portal",
                source_ip=ip[:64],
                dest_ip="127.0.0.1",
                event_type=f"mptc_{ev_name.lower()}"[:80],
                log_level=log_level,
                message=f"[MPTC {ev_name}] {actor}: {details}"[:2000],
                payload_json=ev,
            )
            db.add(raw)
            db.flush()

            # On initial boot, record historical non-breach dev actions cleanly as RawLog baseline;
            # raise immediate ML alerts for real auth lockouts/hijacks and all live events going forward.
            should_alert = is_sensitive and (not is_first_seed or ev_name in ("LOGIN_LOCKOUT", "SESSION_UA_MISMATCH", "LOGIN_FAILED"))
            if should_alert:
                pred = predict_log_anomaly({
                    "failed_login_streak": streak,
                    "hour_of_day": hour,
                    "geo_velocity_kmh": 0.0,
                    "sudo_attempts": 1 if ev_name in ("FACULTY_TOGGLED", "COHORT_PROMOTED", "ADMIN_CREATED") else 0,
                    "message": f"{ev_name}: {details}",
                    "bytes_out_mb": 1.0,
                    "is_new_device": 1 if ev_name == "SESSION_UA_MISMATCH" else 0,
                    "error_rate_5m": 0.7 if "FAIL" in ev_name or "LOCK" in ev_name else 0.15,
                })
                risk = int(pred["risk_score"])
                if ev_name == "SESSION_UA_MISMATCH":
                    risk = max(risk, 86)
                elif ev_name == "LOGIN_LOCKOUT":
                    risk = max(risk, 82)
                elif ev_name in ("LOGIN_FAILED", "LOGIN_BLOCKED_INACTIVE"):
                    risk = max(risk, 56)

                attack_label = {
                    "SESSION_UA_MISMATCH": "Session Hijack Risk",
                    "LOGIN_LOCKOUT": "Brute Force / Lockout",
                    "LOGIN_FAILED": "Failed Login Attempt",
                    "LOGIN_BLOCKED_INACTIVE": "Disabled Account Probe",
                }.get(ev_name, "Privileged Portal Action")

                alert, _ = correlate_and_store_detection(
                    db,
                    module_name="log_anomaly",
                    attack_type=attack_label,
                    risk_score=risk,
                    confidence=max(int(pred["confidence"]), 82),
                    title=f"MPTC {ev_name} by '{actor}'",
                    short_reason=details or "; ".join(pred["reasons"][:2]),
                    actor_user=actor,
                    device_name="mptc-web-portal",
                    source_ip=ip,
                    evidence={"mptc_event": ev_name, "details": details, **pred.get("evidence", {})},
                    source_id=source_id,
                    raw_log_id=raw.id,
                )
                if alert.status != "resolved":
                    summary["alerts_raised"] += 1

        _bump_source(db, source_id, summary["new_audit_events"])
        _set_state(db, "mptc_seen_audit", seen_hashes[-500:])

    return summary


def _scan_apache_logs(db: Session, apache_dir: Optional[Path], source_id: Optional[int]) -> Dict[str, Any]:
    summary: Dict[str, Any] = {"lines_scanned": 0, "threats_detected": 0, "readable": True, "log_path": None}
    if not apache_dir:
        summary["readable"] = False
        return summary

    offsets: Dict[str, int] = dict(_get_state(db, "mptc_apache_offsets", {}) or {})
    access_log = apache_dir / "access.log"
    if not access_log.is_file() and (apache_dir / "other_vhosts_access.log").is_file():
        access_log = apache_dir / "other_vhosts_access.log"
    ip_errors: Dict[str, int] = {}

    try:
        exists = access_log.is_file()
    except OSError:
        exists = False

    if exists:
        summary["log_path"] = str(access_log)
        try:
            size = access_log.stat().st_size
            key = access_log.name
            prev = offsets.get(key)
            if prev is None:
                prev = max(0, size - 65536)
            elif prev > size:
                prev = 0

            if size > prev:
                with access_log.open("rb") as fh:
                    fh.seek(prev)
                    chunk = fh.read(262144)
                    new_pos = fh.tell()
                offsets[key] = new_pos
                text = chunk.decode("utf-8", errors="ignore")
                for line in text.splitlines():
                    summary["lines_scanned"] += 1
                    m = APACHE_LOG_RE.match(line)
                    if not m:
                        continue
                    ip = m.group("ip")
                    path = m.group("path")
                    status_code = int(m.group("status"))
                    if status_code in (403, 404, 500):
                        ip_errors[ip] = ip_errors.get(ip, 0) + 1

                    if "/mptc-" not in path and "mptc" not in line.lower() and status_code < 400:
                        continue

                    for label, rx, base_risk in WEB_ATTACK_RULES:
                        if rx.search(path):
                            pred = predict_intrusion({
                                "protocol_type": "tcp",
                                "service": "http",
                                "duration": 0.4,
                                "src_bytes": float(len(path) * 4),
                                "dst_bytes": 512.0,
                                "count": 28,
                                "srv_count": 20,
                                "serror_rate": 0.1,
                                "rerror_rate": 0.65 if status_code >= 400 else 0.15,
                                "same_srv_rate": 0.9,
                                "dst_host_count": 12,
                                "failed_logins": 0,
                                "port_scan_ratio": 0.35,
                            })
                            risk = max(int(pred["risk_score"]), base_risk)
                            raw = RawLog(
                                source_id=source_id,
                                actor_user="web_client",
                                device_name="mptc-apache-httpd",
                                source_ip=ip[:64],
                                dest_ip="127.0.0.1",
                                event_type="apache_web_attack",
                                log_level="CRITICAL" if risk >= 85 else "WARN",
                                message=f"Apache HTTP probe ({status_code}) {m.group('method')} {path[:300]} from {ip}",
                                payload_json={"attack": label, "status": status_code, "path": path[:400]},
                            )
                            db.add(raw)
                            db.flush()
                            correlate_and_store_detection(
                                db,
                                module_name="intrusion",
                                attack_type=label,
                                risk_score=risk,
                                confidence=max(int(pred["confidence"]), 89),
                                title=f"{label} against MPTC web portal from {ip}",
                                short_reason=f"HTTP {m.group('method')} {path[:120]} returned {status_code}.",
                                actor_user="",
                                device_name="mptc-apache-httpd",
                                source_ip=ip,
                                evidence={"http_status": status_code, "path": path[:240], "rule": label},
                                source_id=source_id,
                                raw_log_id=raw.id,
                            )
                            summary["threats_detected"] += 1
                            break

                for ip, err_cnt in ip_errors.items():
                    if err_cnt >= 12:
                        pred = predict_intrusion({
                            "protocol_type": "tcp",
                            "service": "http",
                            "duration": 2.0,
                            "src_bytes": 1200.0,
                            "dst_bytes": 0.0,
                            "count": err_cnt * 6,
                            "srv_count": err_cnt,
                            "serror_rate": 0.35,
                            "rerror_rate": 0.88,
                            "same_srv_rate": 0.12,
                            "dst_host_count": min(255, err_cnt * 10),
                            "failed_logins": 0,
                            "port_scan_ratio": 0.9,
                        })
                        correlate_and_store_detection(
                            db,
                            module_name="intrusion",
                            attack_type="Probe / Port Scan",
                            risk_score=max(int(pred["risk_score"]), 76),
                            confidence=max(int(pred["confidence"]), 85),
                            title=f"Directory / endpoint scanning burst ({err_cnt} HTTP errors) from {ip}",
                            short_reason=f"IP {ip} triggered {err_cnt} 403/404/500 responses on Apache.",
                            device_name="mptc-apache-httpd",
                            source_ip=ip,
                            evidence={"http_error_burst": err_cnt},
                            source_id=source_id,
                        )
                        summary["threats_detected"] += 1
            else:
                offsets[key] = size
        except PermissionError:
            summary["readable"] = False
        except OSError:
            summary["readable"] = False
    else:
        summary["readable"] = False

    _bump_source(db, source_id, summary["threats_detected"])
    _set_state(db, "mptc_apache_offsets", offsets)
    return summary


def _scan_mptc_mysql(db: Session, mptc_path: Optional[Path], source_id: Optional[int]) -> Dict[str, Any]:
    db_name = str(get_settings().effective_mptc_mysql_config["database"])
    snapshot: Dict[str, Any] = {
        "connected": False,
        "database": db_name,
        "counts": {},
        "recent_logins": [],
        "recent_exam_audits": [],
        "json_sync_drift": None,
        "phishing_flags": 0,
        "anomalies": 0,
    }
    try:
        conn = get_mptc_connection()
    except Exception as exc:
        snapshot["error"] = str(exc)[:180]
        return snapshot

    try:
        with conn.cursor() as cur:
            snapshot["connected"] = True
            counts: Dict[str, int] = {}
            for tbl in ("users", "students", "teachers", "departments", "examinations", "marks", "study_materials", "public_enquiries"):
                try:
                    cur.execute(f"SELECT COUNT(*) AS c FROM `{tbl}`")
                    counts[tbl] = int((cur.fetchone() or {}).get("c", 0))
                except Exception:
                    counts[tbl] = 0
            snapshot["counts"] = counts

            try:
                cur.execute(
                    "SELECT username, role, is_active, last_login FROM users "
                    "WHERE last_login IS NOT NULL ORDER BY last_login DESC LIMIT 6"
                )
                snapshot["recent_logins"] = [
                    {
                        "username": r["username"],
                        "role": r["role"],
                        "is_active": bool(r["is_active"]),
                        "last_login": r["last_login"].isoformat() if r["last_login"] else None,
                    }
                    for r in cur.fetchall()
                ]
            except Exception:
                pass

            try:
                cur.execute(
                    "SELECT id, actor_id, action_type, details, created_at FROM examination_audit_logs "
                    "ORDER BY id DESC LIMIT 6"
                )
                snapshot["recent_exam_audits"] = [
                    {
                        "id": r["id"],
                        "actor": r["actor_id"],
                        "action": r["action_type"],
                        "details": r["details"],
                        "created_at": r["created_at"].isoformat() if r["created_at"] else None,
                    }
                    for r in cur.fetchall()
                ]
            except Exception:
                pass

            # Scan new public_enquiries for malicious/phishing URLs or lures
            watermarks = dict(_get_state(db, "mptc_db_watermarks", {"enquiry_id": 0, "material_id": 0}) or {})
            try:
                cur.execute(
                    "SELECT id, full_name, email, topic, message FROM public_enquiries WHERE id > %s ORDER BY id ASC LIMIT 25",
                    (int(watermarks.get("enquiry_id", 0)),),
                )
                for row in cur.fetchall():
                    watermarks["enquiry_id"] = max(int(watermarks.get("enquiry_id", 0)), int(row["id"]))
                    urls = re.findall(r"https?://[^\s<>\"']+", str(row.get("message") or ""))
                    target = urls[0] if urls else str(row.get("email") or "enquiry-text")
                    pred = predict_phishing(
                        target_value=target[:400],
                        submission_type="url" if urls else "email",
                        email_subject=str(row.get("topic") or "")[:200],
                        email_body=str(row.get("message") or "")[:2000],
                    )
                    if pred["verdict"] != "safe":
                        snapshot["phishing_flags"] += 1
                        correlate_and_store_detection(
                            db,
                            module_name="phishing",
                            attack_type="Phishing Enquiry Link",
                            risk_score=int(pred["risk_score"]),
                            confidence=int(pred["confidence"]),
                            title=f"Suspicious link/lure in MPTC Public Enquiry (#{row['id']})",
                            short_reason="; ".join(pred["reasons"][:2]),
                            actor_user=str(row.get("email") or row.get("full_name") or "enquiry"),
                            device_name="mptc-public-form",
                            evidence={"enquiry_id": row["id"], "target": target[:200], "verdict": pred["verdict"]},
                            source_id=source_id,
                        )
            except Exception:
                pass

            # Scan new study_materials share_url through Phishing AI
            try:
                cur.execute(
                    "SELECT id, title, share_url FROM study_materials WHERE id > %s ORDER BY id ASC LIMIT 25",
                    (int(watermarks.get("material_id", 0)),),
                )
                for row in cur.fetchall():
                    watermarks["material_id"] = max(int(watermarks.get("material_id", 0)), int(row["id"]))
                    url_val = str(row.get("share_url") or "")
                    if not url_val:
                        continue
                    pred = predict_phishing(target_value=url_val[:400], submission_type="url", email_subject=str(row.get("title") or ""))
                    if pred["verdict"] != "safe":
                        snapshot["phishing_flags"] += 1
                        correlate_and_store_detection(
                            db,
                            module_name="phishing",
                            attack_type="Malicious Material Link",
                            risk_score=int(pred["risk_score"]),
                            confidence=int(pred["confidence"]),
                            title=f"Suspicious Study Material URL: {str(row.get('title') or '')[:80]}",
                            short_reason="; ".join(pred["reasons"][:2]),
                            actor_user="faculty_upload",
                            device_name="mptc-resources-db",
                            evidence={"material_id": row["id"], "share_url": url_val[:240]},
                            source_id=source_id,
                        )
            except Exception:
                pass
            _set_state(db, "mptc_db_watermarks", watermarks)

            # Compare row count baseline for sudden mass deletions or rogue admin accounts
            try:
                cur.execute("SELECT COUNT(*) AS c FROM users WHERE role = 'admin' AND is_active = 1")
                counts["active_admins"] = int((cur.fetchone() or {}).get("c", 0))
            except Exception:
                counts["active_admins"] = 1

            prev_counts = _get_state(db, "mptc_db_counts", None)
            if isinstance(prev_counts, dict):
                for check_tbl in ("students", "teachers", "users", "marks"):
                    old_v = int(prev_counts.get(check_tbl, 0) or 0)
                    new_v = int(counts.get(check_tbl, 0) or 0)
                    if old_v >= 10 and new_v < int(old_v * 0.85):
                        snapshot["anomalies"] += 1
                        correlate_and_store_detection(
                            db,
                            module_name="log_anomaly",
                            attack_type="Database Mass Deletion Anomaly",
                            risk_score=91,
                            confidence=94,
                            title=f"Sudden row drop in {db_name}.{check_tbl} ({old_v} -> {new_v})",
                            short_reason=f"Critical data integrity drop detected across {check_tbl}.",
                            actor_user="mysql_monitor",
                            device_name="mptc-mysql-db",
                            evidence={"database": db_name, "table": check_tbl, "previous": old_v, "current": new_v},
                            source_id=source_id,
                        )
                old_adm = int(prev_counts.get("active_admins", 0) or 0)
                new_adm = int(counts.get("active_admins", 0) or 0)
                if new_adm > old_adm and old_adm > 0:
                    snapshot["anomalies"] += 1
                    correlate_and_store_detection(
                        db,
                        module_name="log_anomaly",
                        attack_type="Privileged Account Added",
                        risk_score=86,
                        confidence=90,
                        title=f"New active admin account created in MPTC DB ({old_adm} -> {new_adm})",
                        short_reason=f"Admin account count increased in {db_name}.users; verify authorization.",
                        actor_user="mysql_monitor",
                        device_name="mptc-mysql-db",
                        evidence={"database": db_name, "previous_admins": old_adm, "current_admins": new_adm},
                        source_id=source_id,
                    )
            _set_state(db, "mptc_db_counts", counts)

            # Check JSON fallback store vs MySQL parity (catches silent dbRunSync failures)
            if mptc_path:
                users_json = _read_php_guarded_json(mptc_path / "data" / "users.json.php")
                if isinstance(users_json, dict):
                    j_students = len(users_json.get("students") or [])
                    j_teachers = len(users_json.get("teachers") or [])
                    m_students = int(counts.get("students", 0))
                    m_teachers = int(counts.get("teachers", 0))
                    snapshot["json_sync_drift"] = {
                        "students_json": j_students,
                        "students_mysql": m_students,
                        "teachers_json": j_teachers,
                        "teachers_mysql": m_teachers,
                        "in_sync": (j_students == m_students and j_teachers == m_teachers),
                    }
    finally:
        conn.close()

    return snapshot


def _collect_protected_files(mptc_path: Path) -> Dict[str, Path]:
    files: Dict[str, Path] = {}
    for root_file in ("index.html", ".htaccess", "resources.php"):
        cand = mptc_path / root_file
        if cand.is_file():
            files[root_file] = cand
    for folder in ("admin", "includes", "api", "login"):
        sub = mptc_path / folder
        if sub.is_dir():
            for p in sub.rglob("*"):
                if p.is_file() and p.suffix.lower() in (".php", ".htaccess"):
                    rel = p.relative_to(mptc_path).as_posix()
                    files[rel] = p
    return files


def _scan_file_integrity(db: Session, mptc_path: Optional[Path], source_id: Optional[int]) -> Dict[str, Any]:
    summary = {"tracked_files": 0, "modified": 0, "missing": 0, "untracked_scripts": 0}
    if not mptc_path:
        return summary

    current_files = _collect_protected_files(mptc_path)
    summary["tracked_files"] = len(current_files)
    existing_rows = {row.rel_path: row for row in db.query(WebsiteFileBaseline).all()}
    alerted: Dict[str, str] = dict(_get_state(db, "mptc_fim_alerted", {}) or {})
    now = utc_now()

    if not existing_rows:
        for rel, fp in current_files.items():
            digest = hashlib.sha256(fp.read_bytes()).hexdigest()
            db.add(WebsiteFileBaseline(
                rel_path=rel,
                sha256_hash=digest,
                file_size=fp.stat().st_size,
                status="baseline",
                last_checked_at=now,
            ))
        db.flush()
    else:
        for rel, row in existing_rows.items():
            if row.status == "untracked_script":
                continue
            fp = current_files.get(rel)
            if not fp or not fp.is_file():
                row.status = "missing"
                row.last_checked_at = now
                summary["missing"] += 1
                if alerted.get(rel) != "missing":
                    alerted[rel] = "missing"
                    correlate_and_store_detection(
                        db,
                        module_name="intrusion",
                        attack_type="Website File Tampering",
                        risk_score=92,
                        confidence=96,
                        title=f"Protected MPTC file deleted/missing: {rel}",
                        short_reason=f"Core file {rel} disappeared compared to SHA-256 baseline.",
                        actor_user="fim_watchdog",
                        device_name="mptc-web-files",
                        evidence={"rel_path": rel, "status": "missing"},
                        source_id=source_id,
                    )
            else:
                digest = hashlib.sha256(fp.read_bytes()).hexdigest()
                row.last_checked_at = now
                if digest != row.sha256_hash:
                    row.status = "modified"
                    summary["modified"] += 1
                    if alerted.get(rel) != digest:
                        alerted[rel] = digest
                        correlate_and_store_detection(
                            db,
                            module_name="intrusion",
                            attack_type="Website File Tampering",
                            risk_score=94,
                            confidence=97,
                            title=f"Unauthorized change detected in MPTC file: {rel}",
                            short_reason=f"SHA-256 checksum changed ({row.sha256_hash[:10]} -> {digest[:10]}).",
                            actor_user="fim_watchdog",
                            device_name="mptc-web-files",
                            evidence={"rel_path": rel, "expected": row.sha256_hash, "actual": digest},
                            source_id=source_id,
                        )
                else:
                    row.status = "baseline"
                    alerted.pop(rel, None)

        # Register newly discovered core files into baseline automatically only if not there before
        for rel, fp in current_files.items():
            if rel not in existing_rows:
                digest = hashlib.sha256(fp.read_bytes()).hexdigest()
                db.add(WebsiteFileBaseline(
                    rel_path=rel,
                    sha256_hash=digest,
                    file_size=fp.stat().st_size,
                    status="baseline",
                    last_checked_at=now,
                ))

    # Detect dangerous scripts uploaded inside uploads/ (potential web shells!)
    uploads_dir = mptc_path / "uploads"
    if uploads_dir.is_dir():
        for p in uploads_dir.rglob("*"):
            if p.is_file() and p.suffix.lower() in UPLOAD_DANGEROUS_EXTS:
                rel = p.relative_to(mptc_path).as_posix()
                summary["untracked_scripts"] += 1
                digest = hashlib.sha256(p.read_bytes()).hexdigest()
                existing_row = existing_rows.get(rel)
                if existing_row:
                    existing_row.status = "untracked_script"
                    existing_row.sha256_hash = digest
                    existing_row.last_checked_at = now
                else:
                    db.add(WebsiteFileBaseline(
                        rel_path=rel,
                        sha256_hash=digest,
                        file_size=p.stat().st_size,
                        status="untracked_script",
                        last_checked_at=now,
                    ))
                if alerted.get(rel) != digest:
                    alerted[rel] = digest
                    correlate_and_store_detection(
                        db,
                        module_name="intrusion",
                        attack_type="Suspicious Upload / Web Shell",
                        risk_score=97,
                        confidence=98,
                        title=f"Executable script found in MPTC uploads: {rel}",
                        short_reason="Executable file extension inside public uploads directory violates security policy.",
                        actor_user="fim_watchdog",
                        device_name="mptc-web-files",
                        evidence={"rel_path": rel, "sha256": digest},
                        source_id=source_id,
                    )

    _set_state(db, "mptc_fim_alerted", alerted)
    return summary


def _probe_live_http_headers(candidate_urls: List[str]) -> Dict[str, Any]:
    fallback_4xx: Optional[Dict[str, Any]] = None
    for base_url in candidate_urls:
        parsed = urlparse(base_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        try:
            conn = conn_cls(host, port=port, timeout=1.2)
            conn.request("GET", path)
            resp = conn.getresponse()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            resp.read(256)
            conn.close()
            if resp.status < 400:
                return {"reachable": True, "url": base_url, "status": resp.status, "scheme": parsed.scheme, "headers": headers}
            if resp.status < 500 and fallback_4xx is None:
                fallback_4xx = {"reachable": True, "url": base_url, "status": resp.status, "scheme": parsed.scheme, "headers": headers}
        except Exception:
            continue
    if fallback_4xx is not None:
        return fallback_4xx
    fallback = candidate_urls[0] if candidate_urls else "http://127.0.0.1"
    return {"reachable": False, "url": fallback, "scheme": urlparse(fallback).scheme or "http", "headers": {}}


def _check_posix_permissions(mptc_path: Optional[Path]) -> Dict[str, Any]:
    if os.name == "nt" or not mptc_path:
        return {"applicable": False, "world_writable": [], "world_readable_secrets": []}
    ww: List[str] = []
    wr_secret: List[str] = []
    for rel in ("data", "uploads", "uploads/students", "uploads/teachers", "data/users.json.php", "data/audit_log.json.php"):
        p = mptc_path / rel
        if p.exists():
            try:
                mode = stat.S_IMODE(p.stat().st_mode)
                if mode & stat.S_IWOTH:
                    ww.append(f"{rel} ({oct(mode)[-3:]})")
            except OSError:
                pass
    cfg = mptc_path / "admin" / "includes" / "config.php"
    if cfg.is_file():
        try:
            mode = stat.S_IMODE(cfg.stat().st_mode)
            if mode & stat.S_IROTH:
                wr_secret.append(f"admin/includes/config.php ({oct(mode)[-3:]})")
        except OSError:
            pass
    return {"applicable": True, "world_writable": ww, "world_readable_secrets": wr_secret}


def _upsert_advisory(
    db: Session,
    *,
    check_code: str,
    category: str,
    title: str,
    severity: str,
    computed_status: str,
    current_value: str,
    recommendation: str,
    impact: str,
    auto_fix_hint: str,
) -> None:
    row = db.query(SecurityAdvisory).filter(SecurityAdvisory.check_code == check_code).first()
    now = utc_now()
    if row:
        # Preserve Admin 'acknowledged' unless it recovered to 'pass' or degraded from pass -> fail
        if row.status == "acknowledged" and computed_status in ("warn", "fail"):
            final_status = "acknowledged"
        else:
            final_status = computed_status
        row.category = category
        row.title = title
        row.severity = severity
        row.status = final_status
        row.current_value = current_value[:255]
        row.recommendation = recommendation
        row.impact = impact[:300]
        row.auto_fix_hint = auto_fix_hint
        row.last_checked_at = now
    else:
        db.add(SecurityAdvisory(
            check_code=check_code,
            category=category,
            title=title,
            severity=severity,
            status=computed_status,
            current_value=current_value[:255],
            recommendation=recommendation,
            impact=impact[:300],
            auto_fix_hint=auto_fix_hint,
            last_checked_at=now,
        ))


def _run_security_posture_audit(
    db: Session,
    mptc_path: Optional[Path],
    fim_summary: Dict[str, Any],
    mysql_res: Dict[str, Any],
    apache_res: Dict[str, Any],
) -> Dict[str, Any]:
    settings = get_settings()
    http_info = _probe_live_http_headers(settings.candidate_mptc_urls)
    mptc_db_cfg = settings.effective_mptc_mysql_config
    posix_perm = _check_posix_permissions(mptc_path)

    data_ht = (mptc_path / "data" / ".htaccess").read_text(encoding="utf-8", errors="ignore") if mptc_path and (mptc_path / "data" / ".htaccess").is_file() else ""
    upload_ht = (mptc_path / "uploads" / ".htaccess").read_text(encoding="utf-8", errors="ignore") if mptc_path and (mptc_path / "uploads" / ".htaccess").is_file() else ""
    auth_php = (mptc_path / "includes" / "auth.php").read_text(encoding="utf-8", errors="ignore") if mptc_path and (mptc_path / "includes" / "auth.php").is_file() else ""

    sync_drift = mysql_res.get("json_sync_drift")
    sync_status = "pass" if (sync_drift and sync_drift.get("in_sync")) else ("warn" if sync_drift else "pass")
    sync_val = (
        f"JSON vs MySQL aligned ({sync_drift['students_mysql']} students, {sync_drift['teachers_mysql']} teachers)"
        if (sync_drift and sync_drift.get("in_sync"))
        else (
            f"Drift detected: students JSON={sync_drift['students_json']} vs DB={sync_drift['students_mysql']}"
            if sync_drift
            else "Verified when MPTC MySQL is reachable"
        )
    )

    checks = [
        {
            "check_code": "MPTC-DATA-GUARD",
            "category": "Access Control",
            "title": "Protect MPTC private JSON stores (/data/.htaccess)",
            "severity": "critical",
            "computed_status": "pass" if ("Require all denied" in data_ht or "Deny from all" in data_ht) else "fail",
            "current_value": "HTTP direct access blocked" if "Require all denied" in data_ht else "Missing deny directive",
            "recommendation": "Ensure Apache AllowOverride All is enabled so data/.htaccess blocks direct browser reads to rate_limits & audit logs.",
            "impact": "Prevents outsiders from downloading user hashes or security logs directly.",
            "auto_fix_hint": "Keep `Require all denied` in data/.htaccess and verify Apache AllowOverride.",
        },
        {
            "check_code": "MPTC-UPLOAD-EXEC",
            "category": "Upload Defense",
            "title": "Disable script execution inside uploads/",
            "severity": "critical",
            "computed_status": "pass" if ("php_flag engine off" in upload_ht and "Options -Indexes" in upload_ht) else "fail",
            "current_value": "PHP execution & folder listing disabled" if "php_flag engine off" in upload_ht else "Uploads script guard incomplete",
            "recommendation": "Keep PHP engine turned off in uploads/ and monitor uploads via AegisAI File Integrity Watchdog.",
            "impact": "Blocks uploaded image/file payloads from executing as PHP web shells.",
            "auto_fix_hint": "Verify `php_flag engine off` and `Options -Indexes` remain active in Apache.",
        },
        {
            "check_code": "MPTC-BRUTE-LOCKOUT",
            "category": "Authentication",
            "title": "Login brute-force threshold & lockout enforcement",
            "severity": "high",
            "computed_status": "pass" if ("AUTH_MAX_ATTEMPTS = 5" in auth_php and "AUTH_LOCK_SECONDS = 900" in auth_php) else "warn",
            "current_value": "5 attempts / 15-min lockout detected" if "AUTH_MAX_ATTEMPTS = 5" in auth_php else "Lockout constants not verified",
            "recommendation": "Keep strict 5-attempt lockout on login forms and route all LOGIN_LOCKOUT alerts to AegisAI mobile alerts.",
            "impact": "Stops automated password guessing across student, faculty, and admin portals.",
            "auto_fix_hint": "Review locked IPs in AegisAI Monitor whenever an alert fires.",
        },
        {
            "check_code": "MPTC-HTTPS-TLS",
            "category": "Transport Security",
            "title": "Enable HTTPS / TLS before deploying on college Wi-Fi/LAN",
            "severity": "high",
            "computed_status": "pass" if http_info.get("scheme") == "https" else "warn",
            "current_value": f"Portal URL uses {http_info.get('scheme', 'http').upper()} ({http_info.get('url')})",
            "recommendation": "When exposing MPTC on the college LAN, configure Apache SSL (port 443) so logins and CSRF cookies travel encrypted.",
            "impact": "Protects student/faculty passwords and session cookies from Wi-Fi sniffing.",
            "auto_fix_hint": "Enable Apache mod_ssl with an internal college CA/TLS certificate.",
        },
        {
            "check_code": "MPTC-DB-ROOT-PASS",
            "category": "Database Security",
            "title": "Dedicated MySQL credentials instead of blank root",
            "severity": "high",
            "computed_status": "pass" if (mptc_db_cfg.get("password") and str(mptc_db_cfg.get("user")) != "root") else ("warn" if mptc_db_cfg.get("password") or str(mptc_db_cfg.get("user")) != "root" else "warn"),
            "current_value": f"Using MySQL user '{mptc_db_cfg.get('user')}' on DB '{mptc_db_cfg.get('database')}' ({'password set' if mptc_db_cfg.get('password') else 'empty password'})",
            "recommendation": "Use a strong password-protected non-root MySQL account (e.g. 'mptcadmn' in admin/includes/config.php) across all servers.",
            "impact": "Prevents unauthorized LAN access to marks, students, and examination tables.",
            "auto_fix_hint": "Configure passworded non-root MySQL credentials in config.php & AegisAI .env.",
        },
        {
            "check_code": "MPTC-HTTP-HEADERS",
            "category": "Web Hardening",
            "title": "Verify HTTP Security Headers (X-Frame-Options, nosniff, CSP)",
            "severity": "medium",
            "computed_status": (
                "pass"
                if (http_info.get("reachable") and "x-frame-options" in http_info.get("headers", {}) and "x-content-type-options" in http_info.get("headers", {}))
                else ("warn" if http_info.get("reachable") or "X-Frame-Options: DENY" in auth_php else "fail")
            ),
            "current_value": (
                f"Live HTTP {http_info.get('status')} headers checked at {http_info.get('url')}"
                if http_info.get("reachable")
                else ("Headers enforced on PHP endpoints (Apache HTTP offline)" if "X-Frame-Options: DENY" in auth_php else "Apache unreachable")
            ),
            "recommendation": "Ensure static HTML routes also receive X-Frame-Options & X-Content-Type-Options via Apache httpd.conf or PHP wrapper.",
            "impact": "Defends college portal users against clickjacking and MIME-sniffing.",
            "auto_fix_hint": "Keep Apache mod_headers active so security headers apply globally.",
        },
        {
            "check_code": "MPTC-SESSION-UA",
            "category": "Session Security",
            "title": "Session hijacking User-Agent binding & idle timeout",
            "severity": "medium",
            "computed_status": "pass" if ("SESSION_UA_MISMATCH" in auth_php and "httponly" in auth_php) else "warn",
            "current_value": "HttpOnly + SameSite=Lax + UA binding active" if "SESSION_UA_MISMATCH" in auth_php else "Session flags not verified",
            "recommendation": "AegisAI flags SESSION_UA_MISMATCH immediately as high risk—keep active in all environments.",
            "impact": "Terminates stolen session cookies if replayed from another browser/device.",
            "auto_fix_hint": "Keep strict session UA verification enabled in includes/auth.php.",
        },
        {
            "check_code": "MPTC-FIM-BASELINE",
            "category": "Integrity Watch",
            "title": "Core PHP integrity & upload web-shell defense",
            "severity": "critical",
            "computed_status": (
                "pass"
                if (fim_summary.get("modified", 0) == 0 and fim_summary.get("missing", 0) == 0 and fim_summary.get("untracked_scripts", 0) == 0)
                else "fail"
            ),
            "current_value": f"{fim_summary.get('tracked_files', 0)} files monitored · {fim_summary.get('modified', 0)} modified · {fim_summary.get('untracked_scripts', 0)} scripts in uploads",
            "recommendation": "If files were legitimately updated by you, click 'Approve File Baseline' in Admin Controls; otherwise investigate tampering immediately.",
            "impact": "Detects defacement, hidden backdoors, and unauthorized PHP edits.",
            "auto_fix_hint": "Use AegisAI File Integrity tab to verify modified SHA-256 hashes.",
        },
        {
            "check_code": "MPTC-DB-SYNC-PARITY",
            "category": "Data Integrity",
            "title": "JSON store vs MySQL registration sync parity",
            "severity": "high",
            "computed_status": sync_status,
            "current_value": sync_val,
            "recommendation": "Detects silent MySQL sync errors where JSON stores record a student/staff member without persisting to MySQL.",
            "impact": "Prevents missing student records in timetables, attendance, and exam seating.",
            "auto_fix_hint": "Verify admin/includes/config.php credentials and data/ write state if drift appears.",
        },
    ]

    if posix_perm["applicable"]:
        ww_list = posix_perm["world_writable"]
        wr_cfg = posix_perm["world_readable_secrets"]
        checks.append({
            "check_code": "MPTC-POSIX-PERMS",
            "category": "Linux Permissions",
            "title": "Harden world-writable (777) data/ & uploads/ permissions on Ubuntu",
            "severity": "critical",
            "computed_status": "fail" if ww_list else ("warn" if wr_cfg else "pass"),
            "current_value": (
                f"World-writable (777): {', '.join(ww_list[:3])}"
                if ww_list
                else (f"World-readable config: {', '.join(wr_cfg)}" if wr_cfg else "Linux permissions hardened (no 777 detected)")
            ),
            "recommendation": "World-writable 777 lets any local Ubuntu shell user tamper with audit_log/users.json.php or drop files into uploads/. Ask server admin to switch to www-data group permissions.",
            "impact": "Stops privilege tampering and unauthorized reads of admin/includes/config.php DB passwords.",
            "auto_fix_hint": "Ask admin with sudo: `sudo chown -R mptcadmn:www-data data uploads && sudo chmod -R 770 data uploads && sudo chmod 640 admin/includes/config.php`.",
        })
        if not apache_res.get("readable", True):
            checks.append({
                "check_code": "MPTC-APACHE-LOG-ACCESS",
                "category": "Linux Telemetry",
                "title": "Allow non-root AegisAI read access to Ubuntu Apache logs",
                "severity": "medium",
                "computed_status": "warn",
                "current_value": "Non-root user lacks read access to /var/log/apache2/access.log",
                "recommendation": "AegisAI still monitors MPTC audit logs, MySQL, HTTP headers, & files without sudo; grant `adm` group read access for live Apache SQLi/XSS log tailing.",
                "impact": "Unlocks raw Apache HTTP scanner & SQL injection burst detection.",
                "auto_fix_hint": "Ask admin with sudo: `sudo usermod -aG adm mptcadmn` (then re-login).",
            })

    for item in checks:
        _upsert_advisory(db, **item)
    db.flush()

    all_adv = db.query(SecurityAdvisory).all()
    if not all_adv:
        return {"security_score": 100, "http_reachable": bool(http_info.get("reachable")), "active_url": http_info.get("url")}

    weights = {"critical": 22, "high": 14, "medium": 8, "low": 4}
    penalty = 0
    for a in all_adv:
        w = weights.get(a.severity, 8)
        if a.status == "fail":
            penalty += w
        elif a.status == "warn":
            penalty += int(w * 0.5)
        elif a.status == "acknowledged":
            penalty += int(w * 0.2)
    score = max(0, min(100, 100 - penalty))
    return {"security_score": score, "http_reachable": bool(http_info.get("reachable")), "active_url": http_info.get("url")}


def run_mptc_watchdog_cycle(db: Session, *, trigger: str = "auto", triggered_by: Optional[User] = None) -> Dict[str, Any]:
    with _SCAN_LOCK:
        settings = get_settings()
        mptc_path = settings.resolved_mptc_path
        apache_dir = settings.resolved_apache_log_dir
        auth_src_id, web_src_id = _ensure_mptc_sources(db)

        audit_res = _scan_mptc_audit_and_rate_limits(db, mptc_path, auth_src_id)
        apache_res = _scan_apache_logs(db, apache_dir, web_src_id)
        mysql_res = _scan_mptc_mysql(db, mptc_path, web_src_id)
        fim_res = _scan_file_integrity(db, mptc_path, web_src_id)
        posture_res = _run_security_posture_audit(db, mptc_path, fim_res, mysql_res, apache_res)

        last_run = {
            "last_scan_at": utc_now().isoformat() + "Z",
            "trigger": trigger,
            "mptc_path_found": str(mptc_path) if mptc_path else None,
            "apache_log_dir_found": str(apache_dir) if apache_dir else None,
            "apache_http_reachable": posture_res["http_reachable"],
            "active_url": posture_res.get("active_url"),
            "security_score": posture_res["security_score"],
            "audit_scan": audit_res,
            "apache_scan": apache_res,
            "mysql_snapshot": mysql_res,
            "fim_scan": fim_res,
        }
        _set_state(db, "mptc_last_run", last_run)

        if trigger == "manual" and triggered_by is not None:
            record_audit(
                db,
                actor=triggered_by,
                action="MPTC_MANUAL_SCAN",
                resource_type="mptc_watchdog",
                resource_id="mptc-project",
                details=f"Manual scan: security score {posture_res['security_score']}/100, {audit_res['new_audit_events']} new audit events, {fim_res['modified']} modified files.",
            )
        db.commit()
        return last_run


def rebaseline_mptc_files(db: Session, *, actor: User, ip_address: str = "127.0.0.1") -> Dict[str, Any]:
    settings = get_settings()
    mptc_path = settings.resolved_mptc_path
    if not mptc_path:
        return {"rebaselined": 0, "error": "MPTC project path not found."}

    current_files = _collect_protected_files(mptc_path)
    db.query(WebsiteFileBaseline).filter(WebsiteFileBaseline.status != "untracked_script").delete()
    now = utc_now()
    for rel, fp in current_files.items():
        digest = hashlib.sha256(fp.read_bytes()).hexdigest()
        db.add(WebsiteFileBaseline(
            rel_path=rel,
            sha256_hash=digest,
            file_size=fp.stat().st_size,
            status="baseline",
            last_checked_at=now,
        ))
    _set_state(db, "mptc_fim_alerted", {})
    record_audit(
        db,
        actor=actor,
        action="MPTC_FILE_REBASELINE",
        resource_type="website_fim",
        resource_id="mptc-project",
        details=f"Admin approved fresh SHA-256 baseline for {len(current_files)} MPTC files.",
        ip_address=ip_address,
    )
    db.commit()
    return {"rebaselined": len(current_files), "mptc_path": str(mptc_path)}


def get_mptc_live_snapshot(db: Session) -> Dict[str, Any]:
    settings = get_settings()
    last_run = _get_state(db, "mptc_last_run", {}) or {}
    advisories = (
        db.query(SecurityAdvisory)
        .order_by(SecurityAdvisory.status.asc(), SecurityAdvisory.severity.desc(), SecurityAdvisory.id.asc())
        .all()
    )
    baselines = db.query(WebsiteFileBaseline).order_by(WebsiteFileBaseline.status.desc(), WebsiteFileBaseline.rel_path.asc()).all()
    recent_mptc_logs = (
        db.query(RawLog)
        .filter(RawLog.device_name.in_(["mptc-web-portal", "mptc-apache-httpd", "mptc-mysql-db", "mptc-web-files"]))
        .order_by(RawLog.timestamp.desc(), RawLog.id.desc())
        .limit(20)
        .all()
    )
    open_incidents = (
        db.query(Incident)
        .filter(Incident.status != "resolved")
        .order_by(Incident.risk_score.desc(), Incident.last_seen.desc())
        .limit(8)
        .all()
    )
    unread_high_alerts = (
        db.query(Alert)
        .filter(Alert.status.in_(["open", "correlated"]), Alert.severity.in_(["high", "critical"]))
        .order_by(Alert.detected_at.desc(), Alert.id.desc())
        .limit(12)
        .all()
    )

    return {
        "monitor_enabled": settings.mptc_monitor_enabled,
        "poll_interval_seconds": settings.mptc_poll_interval_seconds,
        "mptc_base_url": last_run.get("active_url") or settings.mptc_base_url or "http://127.0.0.1/mptcadmn/mptc-main-project",
        "last_run": last_run,
        "security_score": last_run.get("security_score", 85),
        "fim_summary": {
            "total": len(baselines),
            "clean": sum(1 for b in baselines if b.status == "baseline"),
            "issues": sum(1 for b in baselines if b.status != "baseline"),
            "flagged_files": [
                {
                    "rel_path": b.rel_path,
                    "status": b.status,
                    "sha256_hash": b.sha256_hash,
                    "file_size": b.file_size,
                    "last_checked_at": b.last_checked_at.isoformat() + "Z",
                }
                for b in baselines
                if b.status != "baseline"
            ],
        },
        "advisories": [
            {
                "id": a.id,
                "check_code": a.check_code,
                "category": a.category,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "current_value": a.current_value,
                "recommendation": a.recommendation,
                "impact": a.impact,
                "auto_fix_hint": a.auto_fix_hint,
                "last_checked_at": a.last_checked_at.isoformat() + "Z",
            }
            for a in advisories
        ],
        "recent_website_activity": [
            {
                "id": r.id,
                "timestamp": r.timestamp.isoformat() + "Z",
                "actor_user": r.actor_user,
                "device_name": r.device_name,
                "source_ip": r.source_ip,
                "event_type": r.event_type,
                "log_level": r.log_level,
                "message": r.message,
            }
            for r in recent_mptc_logs
        ],
        "active_high_alerts": [
            {
                "id": a.id,
                "module_name": a.module_name,
                "attack_type": a.attack_type,
                "severity": a.severity,
                "risk_score": a.risk_score,
                "title": a.title,
                "short_reason": a.short_reason,
                "actor_user": a.actor_user,
                "device_name": a.device_name,
                "source_ip": a.source_ip,
                "status": a.status,
                "detected_at": a.detected_at.isoformat() + "Z",
            }
            for a in unread_high_alerts
        ],
        "open_incidents_count": len(open_incidents),
    }
