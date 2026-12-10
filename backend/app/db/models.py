from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.db.database import Base


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(64), nullable=False, unique=True, index=True)
    email = Column(String(160), nullable=False, unique=True, index=True)
    full_name = Column(String(120), nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(Enum("admin", "analyst", "user", name="user_role_enum"), nullable=False, default="user")
    is_active = Column(Boolean, nullable=False, default=True)
    last_login_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utc_now)


class LogSource(Base):
    __tablename__ = "log_sources"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False)
    source_type = Column(
        Enum("syslog", "firewall", "auth", "dns", "web_proxy", "endpoint", name="source_type_enum"),
        nullable=False,
    )
    host_or_ip = Column(String(120), nullable=False)
    ingest_protocol = Column(String(40), nullable=False, default="JSON/HTTPS")
    description = Column(String(255), nullable=False, default="")
    status = Column(Enum("active", "paused", name="source_status_enum"), nullable=False, default="active")
    events_ingested = Column(Integer, nullable=False, default=0)
    last_event_at = Column(DateTime, nullable=True)
    created_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=utc_now)


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    rule_code = Column(String(40), nullable=False, unique=True)
    name = Column(String(140), nullable=False)
    module_name = Column(
        Enum("phishing", "intrusion", "log_anomaly", "correlation", name="rule_module_enum"),
        nullable=False,
    )
    attack_type = Column(String(80), nullable=False)
    risk_threshold = Column(Integer, nullable=False, default=60)
    min_events_to_correlate = Column(Integer, nullable=False, default=2)
    time_window_minutes = Column(Integer, nullable=False, default=30)
    severity = Column(Enum("low", "medium", "high", "critical", name="rule_sev_enum"), nullable=False, default="high")
    enabled = Column(Boolean, nullable=False, default=True)
    description = Column(String(500), nullable=False, default="")
    updated_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    updated_at = Column(DateTime, nullable=False, default=utc_now, onupdate=utc_now)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_code = Column(String(40), nullable=False, unique=True, index=True)
    title = Column(String(200), nullable=False)
    primary_attack_type = Column(String(80), nullable=False, index=True)
    risk_score = Column(Integer, nullable=False, default=0)
    severity = Column(Enum("low", "medium", "high", "critical", name="inc_sev_enum"), nullable=False, default="medium")
    status = Column(
        Enum("open", "investigating", "resolved", name="inc_status_enum"),
        nullable=False,
        default="open",
        index=True,
    )
    correlated_modules_json = Column(JSON, nullable=False, default=list)
    alert_count = Column(Integer, nullable=False, default=1)
    affected_user = Column(String(120), nullable=False, default="", index=True)
    affected_device = Column(String(120), nullable=False, default="", index=True)
    source_ip = Column(String(64), nullable=False, default="")
    short_reason = Column(String(500), nullable=False, default="")
    timeline_json = Column(JSON, nullable=False, default=list)
    assigned_analyst_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    resolution_notes = Column(Text, nullable=True)
    first_seen = Column(DateTime, nullable=False, default=utc_now)
    last_seen = Column(DateTime, nullable=False, default=utc_now)
    resolved_at = Column(DateTime, nullable=True)

    alerts = relationship("Alert", back_populates="incident")


class RawLog(Base):
    __tablename__ = "raw_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    source_id = Column(Integer, ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True)
    timestamp = Column(DateTime, nullable=False, default=utc_now, index=True)
    actor_user = Column(String(120), nullable=False, default="", index=True)
    device_name = Column(String(120), nullable=False, default="", index=True)
    source_ip = Column(String(64), nullable=False, default="")
    dest_ip = Column(String(64), nullable=False, default="")
    event_type = Column(String(80), nullable=False, default="system_log", index=True)
    log_level = Column(Enum("INFO", "WARN", "ERROR", "CRITICAL", name="raw_level_enum"), nullable=False, default="INFO")
    message = Column(Text, nullable=False)
    payload_json = Column(JSON, nullable=True)
    analyzed = Column(Boolean, nullable=False, default=True)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    source_id = Column(Integer, ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True)
    raw_log_id = Column(Integer, ForeignKey("raw_logs.id", ondelete="SET NULL"), nullable=True)
    module_name = Column(Enum("phishing", "intrusion", "log_anomaly", name="alert_mod_enum"), nullable=False, index=True)
    attack_type = Column(String(80), nullable=False, index=True)
    severity = Column(Enum("low", "medium", "high", "critical", name="alert_sev_enum"), nullable=False, default="medium")
    risk_score = Column(Integer, nullable=False, default=0)
    confidence = Column(Integer, nullable=False, default=0)
    title = Column(String(200), nullable=False)
    short_reason = Column(String(500), nullable=False)
    actor_user = Column(String(120), nullable=False, default="")
    device_name = Column(String(120), nullable=False, default="")
    source_ip = Column(String(64), nullable=False, default="")
    evidence_json = Column(JSON, nullable=False, default=dict)
    status = Column(
        Enum("open", "correlated", "resolved", "false_positive", name="alert_status_enum"),
        nullable=False,
        default="open",
    )
    detected_at = Column(DateTime, nullable=False, default=utc_now, index=True)

    incident = relationship("Incident", back_populates="alerts")


class PhishingSubmission(Base):
    __tablename__ = "phishing_submissions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    submitted_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    submission_type = Column(Enum("email", "url", "domain", name="phish_sub_type_enum"), nullable=False, default="url")
    target_value = Column(String(512), nullable=False)
    email_subject = Column(String(255), nullable=False, default="")
    email_body = Column(Text, nullable=True)
    verdict = Column(Enum("safe", "suspicious", "dangerous", name="phish_verdict_enum"), nullable=False)
    risk_score = Column(Integer, nullable=False, default=0)
    confidence = Column(Integer, nullable=False, default=0)
    reasons_json = Column(JSON, nullable=False, default=list)
    linked_alert_id = Column(Integer, ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=utc_now)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    actor_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_username = Column(String(64), nullable=False)
    actor_role = Column(String(32), nullable=False)
    action = Column(String(80), nullable=False, index=True)
    resource_type = Column(String(60), nullable=False)
    resource_id = Column(String(64), nullable=False, default="")
    details = Column(String(500), nullable=False, default="")
    ip_address = Column(String(64), nullable=False, default="127.0.0.1")
    created_at = Column(DateTime, nullable=False, default=utc_now, index=True)


class SecurityReport(Base):
    __tablename__ = "security_reports"

    id = Column(Integer, primary_key=True, autoincrement=True)
    report_title = Column(String(180), nullable=False)
    report_type = Column(String(60), nullable=False, default="Executive Summary")
    generated_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    period_days = Column(Integer, nullable=False, default=7)
    summary_json = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, nullable=False, default=utc_now)


class WebsiteFileBaseline(Base):
    __tablename__ = "website_file_baselines"

    id = Column(Integer, primary_key=True, autoincrement=True)
    rel_path = Column(String(255), nullable=False, unique=True, index=True)
    sha256_hash = Column(String(64), nullable=False)
    file_size = Column(Integer, nullable=False, default=0)
    status = Column(
        Enum("baseline", "modified", "missing", "untracked_script", name="fim_status_enum"),
        nullable=False,
        default="baseline",
    )
    last_checked_at = Column(DateTime, nullable=False, default=utc_now)
    created_at = Column(DateTime, nullable=False, default=utc_now)


class SecurityAdvisory(Base):
    __tablename__ = "security_advisories"

    id = Column(Integer, primary_key=True, autoincrement=True)
    check_code = Column(String(50), nullable=False, unique=True, index=True)
    category = Column(String(60), nullable=False, default="Web Hardening")
    title = Column(String(180), nullable=False)
    severity = Column(Enum("low", "medium", "high", "critical", name="adv_sev_enum"), nullable=False, default="medium")
    status = Column(
        Enum("fail", "warn", "pass", "acknowledged", name="adv_status_enum"),
        nullable=False,
        default="warn",
    )
    current_value = Column(String(255), nullable=False, default="")
    recommendation = Column(Text, nullable=False)
    impact = Column(String(300), nullable=False, default="")
    auto_fix_hint = Column(Text, nullable=False, default="")
    acknowledged_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    acknowledged_at = Column(DateTime, nullable=True)
    last_checked_at = Column(DateTime, nullable=False, default=utc_now)


class MonitorState(Base):
    __tablename__ = "monitor_state"

    state_key = Column(String(80), primary_key=True)
    state_value = Column(JSON, nullable=False, default=dict)
    updated_at = Column(DateTime, nullable=False, default=utc_now, onupdate=utc_now)
