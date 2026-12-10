from datetime import datetime, timezone
from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.db.models import AuditLog, DetectionRule, User


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def seed_initial_data(db: Session) -> None:
    """
    Initialize core role accounts and ML detection rule thresholds cleanly.
    Zero demo alerts, fake incidents, or dummy corporate logs are seeded—all telemetry
    comes exclusively from live MPTC website monitoring and real user checks.
    """
    if db.query(User).count() > 0:
        return

    admin = User(
        username="admin",
        email="admin@aegisai.local",
        full_name="College Security Administrator",
        password_hash=hash_password("Admin@123"),
        role="admin",
        is_active=True,
    )
    analyst = User(
        username="analyst",
        email="analyst@aegisai.local",
        full_name="MPTC Security Analyst",
        password_hash=hash_password("Analyst@123"),
        role="analyst",
        is_active=True,
    )
    user_demo = User(
        username="user",
        email="user@aegisai.local",
        full_name="Portal Security User",
        password_hash=hash_password("User@123"),
        role="user",
        is_active=True,
    )
    db.add_all([admin, analyst, user_demo])
    db.flush()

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
            description="Detects brute-force streaks, off-hours shell/admin mutations, and outlier transfers.",
            updated_by_id=admin.id,
        ),
        DetectionRule(
            rule_code="CORR-UNIFIED-01",
            name="Cross-Module Correlation Engine (User + Device + IP + Time)",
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
    db.add(
        AuditLog(
            actor_user_id=admin.id,
            actor_username="admin",
            actor_role="admin",
            action="SYSTEM_INITIALIZED",
            resource_type="platform",
            resource_id="aegis_ai",
            details="Initialized AegisAI in clean live-monitoring mode (zero demo incidents).",
            created_at=_utc_now(),
        )
    )
    db.commit()
