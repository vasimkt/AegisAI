from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.db.models import (
    AuditLog,
    DetectionRule,
    LogSource,
    PhishingSubmission,
    RawLog,
    User,
)
from app.ml.predictors import predict_intrusion, predict_log_anomaly, predict_phishing
from app.services.correlation import correlate_and_store_detection


def _utc_ago(minutes: int) -> datetime:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).replace(tzinfo=None)


def seed_initial_data(db: Session) -> None:
    if db.query(User).count() > 0:
        return

    # 1. Default Role-Based Users (bcrypt password hashes)
    admin = User(
        username="admin",
        email="admin@aegisai.local",
        full_name="Aegis Security Administrator",
        password_hash=hash_password("Admin@123"),
        role="admin",
        is_active=True,
    )
    analyst = User(
        username="analyst",
        email="analyst@aegisai.local",
        full_name="Priya Nair (SOC Lead Analyst)",
        password_hash=hash_password("Analyst@123"),
        role="analyst",
        is_active=True,
    )
    user_demo = User(
        username="user",
        email="user@aegisai.local",
        full_name="Rahul Menon (Corporate User)",
        password_hash=hash_password("User@123"),
        role="user",
        is_active=True,
    )
    user_alice = User(
        username="alice",
        email="alice@corp.local",
        full_name="Alice Kurian (Finance Lead)",
        password_hash=hash_password("User@123"),
        role="user",
        is_active=True,
    )
    db.add_all([admin, analyst, user_demo, user_alice])
    db.flush()

    # 2. Log Sources
    src_auth = LogSource(
        name="Corporate IAM & SSH Gateway",
        source_type="auth",
        host_or_ip="10.0.1.15",
        ingest_protocol="JSON/HTTPS",
        description="Linux PAM, SSHD, and SSO sign-in events",
        status="active",
        events_ingested=4,
        last_event_at=_utc_ago(8),
        created_by_id=admin.id,
    )
    src_fw = LogSource(
        name="Perimeter Firewall FW-01",
        source_type="firewall",
        host_or_ip="10.0.0.1",
        ingest_protocol="Syslog TLS",
        description="North-south packet flow summaries and SYN telemetry",
        status="active",
        events_ingested=3,
        last_event_at=_utc_ago(5),
        created_by_id=admin.id,
    )
    src_end = LogSource(
        name="Finance Workstation EDR",
        source_type="endpoint",
        host_or_ip="WS-FIN-04",
        ingest_protocol="Agent JSON",
        description="Process execution, sudo auditd, and outbound volume",
        status="active",
        events_ingested=2,
        last_event_at=_utc_ago(6),
        created_by_id=admin.id,
    )
    src_dns = LogSource(
        name="Internal DNS & Mail Relay",
        source_type="dns",
        host_or_ip="10.0.1.53",
        ingest_protocol="Webhook",
        description="Email link inspections & recursive DNS queries",
        status="active",
        events_ingested=2,
        last_event_at=_utc_ago(14),
        created_by_id=admin.id,
    )
    db.add_all([src_auth, src_fw, src_end, src_dns])
    db.flush()

    # 3. Configurable Detection Rules & Thresholds
    rules = [
        DetectionRule(
            rule_code="PHISH-ML-01",
            name="Malicious URL, Lookalike Domain & Phishing Email",
            module_name="phishing",
            attack_type="Phishing",
            risk_threshold=45,
            min_events_to_correlate=2,
            time_window_minutes=30,
            severity="high",
            enabled=True,
            description="Flags lookalike brand spoofs, punycode, suspicious TLDs, and credential lures via ML.",
            updated_by_id=admin.id,
        ),
        DetectionRule(
            rule_code="INTR-DOS-01",
            name="Network Volumetric DoS / SYN Flood Detection",
            module_name="intrusion",
            attack_type="DoS",
            risk_threshold=55,
            min_events_to_correlate=2,
            time_window_minutes=20,
            severity="critical",
            enabled=True,
            description="Detects abnormal connection floods, SYN error bursts, and host exhaustion.",
            updated_by_id=admin.id,
        ),
        DetectionRule(
            rule_code="INTR-PROBE-01",
            name="Reconnaissance & Multi-Port Scanning",
            module_name="intrusion",
            attack_type="Probe / Port Scan",
            risk_threshold=48,
            min_events_to_correlate=2,
            time_window_minutes=30,
            severity="high",
            enabled=True,
            description="Detects distributed port scans and service probing from external or lateral hosts.",
            updated_by_id=admin.id,
        ),
        DetectionRule(
            rule_code="LOG-ANOM-01",
            name="Auth Burst, Impossible Travel & Privilege Anomaly",
            module_name="log_anomaly",
            attack_type="Log Anomaly",
            risk_threshold=45,
            min_events_to_correlate=2,
            time_window_minutes=30,
            severity="high",
            enabled=True,
            description="Detects SSH/sudo brute-force streaks, off-hours shell commands, and outlier transfers.",
            updated_by_id=admin.id,
        ),
        DetectionRule(
            rule_code="CORR-UNIFIED-01",
            name="Cross-Module Correlation Engine (User + Device + Time)",
            module_name="correlation",
            attack_type="Multi-Stage Attack",
            risk_threshold=50,
            min_events_to_correlate=2,
            time_window_minutes=30,
            severity="critical",
            enabled=True,
            description="Combines related signals from phishing, network intrusion, and logs into one incident.",
            updated_by_id=admin.id,
        ),
    ]
    db.add_all(rules)
    db.flush()

    # 4. Seed Scenario A: Coordinated Multi-Stage Incident around user `alice` on `WS-FIN-04`
    phish_url = "http://micros0ft-verify-login.tk/verify/password?user=alice"
    phish_pred = predict_phishing(
        "email",
        phish_url,
        "URGENT: Password Reset Required",
        "Your corporate Microsoft 365 account will be suspended within 24 hours. Click http://micros0ft-verify-login.tk/verify/password immediately.",
    )
    raw_phish = RawLog(
        source_id=src_dns.id,
        timestamp=_utc_ago(16),
        actor_user="alice",
        device_name="WS-FIN-04",
        source_ip="10.14.2.45",
        dest_ip="185.199.110.42",
        event_type="phishing_submission",
        log_level="WARN",
        message=f"User alice reported suspicious login link: {phish_url}",
        payload_json=phish_pred,
    )
    db.add(raw_phish)
    db.flush()

    phish_alert, _ = correlate_and_store_detection(
        db,
        module_name="phishing",
        attack_type=phish_pred["attack_type"],
        risk_score=phish_pred["risk_score"],
        confidence=phish_pred["confidence"],
        title="Phishing Lure Clicked/Reported: micros0ft-verify-login.tk",
        short_reason="; ".join(phish_pred["reasons"][:2]),
        actor_user="alice",
        device_name="WS-FIN-04",
        source_ip="10.14.2.45",
        evidence=phish_pred["evidence"],
        source_id=src_dns.id,
        raw_log_id=raw_phish.id,
        detected_at=_utc_ago(16),
    )
    db.add(
        PhishingSubmission(
            submitted_by_user_id=user_alice.id,
            submission_type="email",
            target_value=phish_url,
            email_subject="URGENT: Password Reset Required",
            email_body="Your corporate Microsoft 365 account will be suspended within 24 hours.",
            verdict=phish_pred["verdict"],
            risk_score=phish_pred["risk_score"],
            confidence=phish_pred["confidence"],
            reasons_json=phish_pred["reasons"],
            linked_alert_id=phish_alert.id,
        )
    )

    log_msg_1 = "11 failed password attempts followed by sudo usermod -aG sudo alice from 185.220.101.4"
    log_pred_1 = predict_log_anomaly({
        "message": log_msg_1,
        "event_type": "auth_sudo",
        "log_level": "CRITICAL",
        "hour_of_day": 2,
        "failed_login_streak": 11,
        "geo_velocity_kmh": 1420.0,
        "sudo_attempts": 5,
        "bytes_out_mb": 45.0,
        "is_new_device": 0,
        "error_rate_5m": 0.65,
    })
    raw_log_1 = RawLog(
        source_id=src_auth.id,
        timestamp=_utc_ago(11),
        actor_user="alice",
        device_name="WS-FIN-04",
        source_ip="10.14.2.45",
        dest_ip="10.0.1.15",
        event_type="auth_sudo",
        log_level="CRITICAL",
        message=log_msg_1,
        payload_json=log_pred_1,
    )
    db.add(raw_log_1)
    db.flush()

    correlate_and_store_detection(
        db,
        module_name="log_anomaly",
        attack_type=log_pred_1["attack_type"],
        risk_score=log_pred_1["risk_score"],
        confidence=log_pred_1["confidence"],
        title="Abnormal Auth & Privilege Escalation on WS-FIN-04",
        short_reason="; ".join(log_pred_1["reasons"][:2]),
        actor_user="alice",
        device_name="WS-FIN-04",
        source_ip="10.14.2.45",
        evidence=log_pred_1["evidence"],
        source_id=src_auth.id,
        raw_log_id=raw_log_1.id,
        detected_at=_utc_ago(11),
    )

    intr_payload_1 = {
        "protocol_type": "tcp",
        "service": "private",
        "duration": 1.4,
        "src_bytes": 140.0,
        "dst_bytes": 45.0,
        "count": 148,
        "srv_count": 3,
        "serror_rate": 0.48,
        "rerror_rate": 0.78,
        "same_srv_rate": 0.08,
        "dst_host_count": 212,
        "failed_logins": 0,
        "port_scan_ratio": 0.91,
    }
    intr_pred_1 = predict_intrusion(intr_payload_1)
    raw_intr_1 = RawLog(
        source_id=src_fw.id,
        timestamp=_utc_ago(7),
        actor_user="alice",
        device_name="WS-FIN-04",
        source_ip="10.14.2.45",
        dest_ip="10.0.1.25",
        event_type="network_flow",
        log_level="ERROR",
        message="Internal lateral port scan across 212 hosts from WS-FIN-04 (10.14.2.45)",
        payload_json=intr_pred_1,
    )
    db.add(raw_intr_1)
    db.flush()

    correlate_and_store_detection(
        db,
        module_name="intrusion",
        attack_type=intr_pred_1["attack_type"],
        risk_score=intr_pred_1["risk_score"],
        confidence=intr_pred_1["confidence"],
        title="Lateral Port Scan Detected from WS-FIN-04",
        short_reason="; ".join(intr_pred_1["reasons"][:2]),
        actor_user="alice",
        device_name="WS-FIN-04",
        source_ip="10.14.2.45",
        evidence=intr_pred_1["evidence"],
        source_id=src_fw.id,
        raw_log_id=raw_intr_1.id,
        detected_at=_utc_ago(7),
    )

    # 5. Seed Scenario B: Perimeter DoS Flood (Separate host)
    dos_payload = {
        "protocol_type": "tcp",
        "service": "http",
        "duration": 0.2,
        "src_bytes": 12.0,
        "dst_bytes": 0.0,
        "count": 410,
        "srv_count": 395,
        "serror_rate": 0.94,
        "rerror_rate": 0.04,
        "same_srv_rate": 0.98,
        "dst_host_count": 250,
        "failed_logins": 0,
        "port_scan_ratio": 0.05,
    }
    dos_pred = predict_intrusion(dos_payload)
    raw_dos = RawLog(
        source_id=src_fw.id,
        timestamp=_utc_ago(4),
        actor_user="",
        device_name="EDGE-WAF-01",
        source_ip="45.142.212.19",
        dest_ip="10.0.0.10",
        event_type="network_flow",
        log_level="CRITICAL",
        message="High-rate SYN flood hitting HTTPS ingress from 45.142.212.19 (410 req/s)",
        payload_json=dos_pred,
    )
    db.add(raw_dos)
    db.flush()

    correlate_and_store_detection(
        db,
        module_name="intrusion",
        attack_type=dos_pred["attack_type"],
        risk_score=dos_pred["risk_score"],
        confidence=dos_pred["confidence"],
        title="SYN Flood Attack on EDGE-WAF-01",
        short_reason="; ".join(dos_pred["reasons"][:2]),
        actor_user="",
        device_name="EDGE-WAF-01",
        source_ip="45.142.212.19",
        evidence=dos_pred["evidence"],
        source_id=src_fw.id,
        raw_log_id=raw_dos.id,
        detected_at=_utc_ago(4),
    )

    # 6. Seed Normal Baseline Logs & Safe User Phishing Check
    raw_ok = RawLog(
        source_id=src_auth.id,
        timestamp=_utc_ago(2),
        actor_user="user",
        device_name="WS-ENG-12",
        source_ip="10.14.5.19",
        dest_ip="10.0.1.15",
        event_type="sso_login",
        log_level="INFO",
        message="Successful SSO login for rahul on managed workstation WS-ENG-12",
        payload_json={"status": "normal"},
    )
    safe_phish = predict_phishing("url", "https://github.com/scikit-learn/scikit-learn")
    db.add(raw_ok)
    db.add(
        PhishingSubmission(
            submitted_by_user_id=user_demo.id,
            submission_type="url",
            target_value="https://github.com/scikit-learn/scikit-learn",
            verdict=safe_phish["verdict"],
            risk_score=safe_phish["risk_score"],
            confidence=safe_phish["confidence"],
            reasons_json=safe_phish["reasons"],
        )
    )

    # 7. Seed Initial Audit Log Entries
    db.add_all([
        AuditLog(
            actor_user_id=admin.id,
            actor_username="admin",
            actor_role="admin",
            action="SYSTEM_INITIALIZED",
            resource_type="platform",
            resource_id="aegis_ai",
            details="Initialized AegisAI database, 3 ML models, default detection rules, and telemetry sources.",
            created_at=_utc_ago(25),
        ),
        AuditLog(
            actor_user_id=user_alice.id,
            actor_username="alice",
            actor_role="user",
            action="PHISHING_SUBMITTED",
            resource_type="phishing_submission",
            resource_id="1",
            details="Submitted suspicious Microsoft lookalike email/URL; correlated with INC-2026-0001.",
            created_at=_utc_ago(16),
        ),
    ])
    db.commit()
