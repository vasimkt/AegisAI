import os
import sys
from pathlib import Path
from fastapi.testclient import TestClient

# Always run tests against an isolated test DB so live XAMPP `aegis_ai` remains 100% clean
os.environ["MYSQL_DATABASE"] = "aegis_ai_test"

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import app  # noqa: E402
from app.db.database import SessionLocal  # noqa: E402
from app.db.models import User  # noqa: E402
from app.core.security import verify_password  # noqa: E402


def _token_for(client: TestClient, username: str, password: str) -> str:
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return res.json()["access_token"]


def test_health_bcrypt_and_jwt_isolation():
    with TestClient(app) as client:
        h = client.get("/api/auth/health")
        assert h.status_code == 200
        body = h.json()
        assert body["database_connected"] is True
        assert set(body["models"].keys()) == {"phishing", "intrusion", "log_anomaly"}

        # Verify passwords in MySQL are stored as real bcrypt hashes & no dummy corporate data exists
        db = SessionLocal()
        try:
            u = db.query(User).filter(User.username == "analyst").first()
            assert u is not None
            assert u.password_hash.startswith("$2")
            assert verify_password("Analyst@123", u.password_hash) is True
            assert db.query(User).filter(User.username == "alice").first() is None
        finally:
            db.close()

        # Unauthenticated rejected
        assert client.get("/api/analyst/incidents").status_code == 401
        assert client.get("/api/admin/users").status_code == 401

        # Bad password returns 401
        assert client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401

        t_user = _token_for(client, "user", "User@123")
        t_analyst = _token_for(client, "analyst", "Analyst@123")
        t_admin = _token_for(client, "admin", "Admin@123")

        # Strict per-role access boundaries
        assert client.get("/api/user/submissions", headers={"Authorization": f"Bearer {t_user}"}).status_code == 200
        assert client.get("/api/analyst/incidents", headers={"Authorization": f"Bearer {t_user}"}).status_code == 403
        assert client.get("/api/admin/users", headers={"Authorization": f"Bearer {t_user}"}).status_code == 403

        assert client.get("/api/analyst/incidents", headers={"Authorization": f"Bearer {t_analyst}"}).status_code == 200
        assert client.get("/api/admin/users", headers={"Authorization": f"Bearer {t_analyst}"}).status_code == 403
        assert client.get("/api/user/submissions", headers={"Authorization": f"Bearer {t_analyst}"}).status_code == 403

        assert client.get("/api/admin/users", headers={"Authorization": f"Bearer {t_admin}"}).status_code == 200
        assert client.get("/api/analyst/incidents", headers={"Authorization": f"Bearer {t_admin}"}).status_code == 403
        assert client.get("/api/user/submissions", headers={"Authorization": f"Bearer {t_admin}"}).status_code == 403


def test_user_phishing_and_ml_correlation_and_resolution():
    with TestClient(app) as client:
        t_user = _token_for(client, "user", "User@123")
        t_analyst = _token_for(client, "analyst", "Analyst@123")

        # Safe URL check
        safe_res = client.post(
            "/api/user/phishing-check",
            headers={"Authorization": f"Bearer {t_user}"},
            json={"submission_type": "url", "target_value": "https://scikit-learn.org/stable/"},
        )
        assert safe_res.status_code == 200
        assert safe_res.json()["submission"]["verdict"] == "safe"

        # Dangerous phishing domain check
        bad_res = client.post(
            "/api/user/phishing-check",
            headers={"Authorization": f"Bearer {t_user}"},
            json={
                "submission_type": "email",
                "target_value": "http://paypa1-verify-account.tk/urgent/otp",
                "email_subject": "URGENT: Account Suspended",
                "email_body": "Verify OTP within 24 hours immediately.",
                "actor_user": "pytest.target",
                "device_name": "WS-TEST-99",
            },
        )
        assert bad_res.status_code == 200
        assert bad_res.json()["submission"]["verdict"] == "dangerous"
        assert bad_res.json()["submission"]["risk_score"] >= 70

        # Analyst simulates full 3-module correlation chain -> single multi-stage incident
        sim = client.post(
            "/api/analyst/ingest/simulate-attack-chain?target_user=pytest.chain&device_name=WS-PY-77&source_ip=10.77.77.7",
            headers={"Authorization": f"Bearer {t_analyst}"},
        )
        assert sim.status_code == 200
        inc = sim.json()["correlated_incident"]
        assert inc is not None
        assert inc["alert_count"] == 3
        assert set(inc["correlated_modules"]) == {"phishing", "log_anomaly", "intrusion"}
        assert inc["primary_attack_type"] == "Multi-Stage Attack"
        assert inc["risk_score"] >= 85
        assert len(inc["timeline"]) == 3

        # Alerts grouped by attack type
        al = client.get("/api/analyst/alerts", headers={"Authorization": f"Bearer {t_analyst}"})
        assert al.status_code == 200
        assert len(al.json()["grouped_by_attack_type"]) >= 2

        # Analyst investigates and marks resolved + audit verification
        res_upd = client.patch(
            f"/api/analyst/incidents/{inc['id']}",
            headers={"Authorization": f"Bearer {t_analyst}"},
            json={"status": "resolved", "resolution_notes": "Contained endpoint & revoked session in pytest."},
        )
        assert res_upd.status_code == 200
        assert res_upd.json()["status"] == "resolved"
        assert res_upd.json()["resolved_at"] is not None


def test_admin_sources_rules_reports_and_audit_trail():
    with TestClient(app) as client:
        t_admin = _token_for(client, "admin", "Admin@123")

        # Add log source
        src = client.post(
            "/api/admin/sources",
            headers={"Authorization": f"Bearer {t_admin}"},
            json={
                "name": "Pytest Cloud Proxy",
                "source_type": "web_proxy",
                "host_or_ip": "10.99.0.10",
                "ingest_protocol": "JSON/HTTPS",
                "description": "Integration test proxy",
            },
        )
        assert src.status_code == 201

        # Update rule threshold and verify audit record
        rules = client.get("/api/admin/rules", headers={"Authorization": f"Bearer {t_admin}"}).json()
        r0 = rules[0]
        upd = client.patch(
            f"/api/admin/rules/{r0['id']}",
            headers={"Authorization": f"Bearer {t_admin}"},
            json={"risk_threshold": r0["risk_threshold"]},
        )
        assert upd.status_code == 200

        # Generate report & CSV download
        rep = client.post(
            "/api/admin/reports",
            headers={"Authorization": f"Bearer {t_admin}"},
            json={"report_title": "Pytest Audit Report", "report_type": "Summary", "period_days": 7},
        )
        assert rep.status_code == 201
        rid = rep.json()["id"]
        csv_res = client.get(f"/api/admin/reports/{rid}/csv", headers={"Authorization": f"Bearer {t_admin}"})
        assert csv_res.status_code == 200
        assert "Incident Code" in csv_res.text

        audits = client.get("/api/admin/audit-logs", headers={"Authorization": f"Bearer {t_admin}"}).json()
        actions = [a["action"] for a in audits]
        assert "LOG_SOURCE_ADDED" in actions
        assert "RULE_UPDATED" in actions
        assert "REPORT_GENERATED" in actions
        assert "INCIDENT_RESOLVED" in actions


def test_mptc_integrated_watchdog_and_monitor_rbac():
    with TestClient(app) as client:
        t_user = _token_for(client, "user", "User@123")
        t_analyst = _token_for(client, "analyst", "Analyst@123")
        t_admin = _token_for(client, "admin", "Admin@123")

        # User cannot access unified MPTC SOC monitor routes
        assert client.get("/api/monitor/overview", headers={"Authorization": f"Bearer {t_user}"}).status_code == 403
        assert client.post("/api/monitor/scan-now", headers={"Authorization": f"Bearer {t_user}"}).status_code == 403
        assert client.post("/api/admin/mptc/rebaseline", headers={"Authorization": f"Bearer {t_user}"}).status_code == 403

        # Analyst cannot call Admin-only MPTC rebaseline
        assert client.post("/api/admin/mptc/rebaseline", headers={"Authorization": f"Bearer {t_analyst}"}).status_code == 403

        # Both Admin & Analyst can run & inspect MPTC live monitor
        scan = client.post("/api/monitor/scan-now", headers={"Authorization": f"Bearer {t_analyst}"})
        assert scan.status_code == 200, scan.text
        scan_body = scan.json()["scan"]
        assert scan_body["mptc_path_found"] is not None
        assert 0 <= scan_body["security_score"] <= 100
        assert scan_body["fim_scan"]["tracked_files"] >= 5
        assert scan_body["mysql_snapshot"]["connected"] is True

        ov = client.get("/api/monitor/overview", headers={"Authorization": f"Bearer {t_admin}"})
        assert ov.status_code == 200
        ov_body = ov.json()
        assert ov_body["viewer"]["role"] == "admin"
        assert len(ov_body["mptc"]["advisories"]) >= 6
        assert ov_body["mptc"]["fim_summary"]["total"] >= 5

        alerts_res = client.get("/api/monitor/alerts?since_id=0", headers={"Authorization": f"Bearer {t_admin}"})
        assert alerts_res.status_code == 200
        assert "latest_alert_id" in alerts_res.json()

        adv_code = ov_body["mptc"]["advisories"][0]["check_code"]
        ack = client.post(
            f"/api/monitor/advisories/{adv_code}/acknowledge",
            headers={"Authorization": f"Bearer {t_admin}"},
        )
        assert ack.status_code == 200
        assert ack.json()["status"] == "acknowledged"

        reb = client.post("/api/admin/mptc/rebaseline", headers={"Authorization": f"Bearer {t_admin}"})
        assert reb.status_code == 200
        assert reb.json()["rebaselined"] >= 5


def test_ubuntu_php_config_parser_and_db_auto_discovery(tmp_path):
    from app.core.config import Settings, parse_mptc_php_config

    fake_mptc = tmp_path / "mptc-main-project"
    (fake_mptc / "data").mkdir(parents=True)
    cfg_dir = fake_mptc / "admin" / "includes"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "config.php").write_text(
        "<?php\n"
        "define('DB_HOST', '127.0.0.1');\n"
        "define('DB_PORT', '3306');\n"
        "define('DB_NAME', 'mptcadmn');\n"
        "define('DB_USER', 'mptcadmn');\n"
        "define('DB_PASS', 'CollegeSecret#1');\n",
        encoding="utf-8",
    )

    parsed = parse_mptc_php_config(fake_mptc)
    assert parsed["DB_NAME"] == "mptcadmn"
    assert parsed["DB_USER"] == "mptcadmn"

    s = Settings(mptc_project_path=str(fake_mptc), mptc_mysql_database="", mptc_mysql_user="")
    eff = s.effective_mptc_mysql_config
    assert eff["database"] == "mptcadmn"
    assert eff["user"] == "mptcadmn"
    assert eff["password"] == "CollegeSecret#1"
    assert eff["from_php_config"] is True
