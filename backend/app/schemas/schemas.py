from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    full_name: str
    role: Literal["admin", "analyst", "user"]
    is_active: bool
    last_login_at: Optional[datetime] = None
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    email: str = Field(..., min_length=5, max_length=160)
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=6, max_length=128)
    role: Literal["admin", "analyst", "user"] = "user"


class UserStatusUpdateRequest(BaseModel):
    is_active: Optional[bool] = None
    role: Optional[Literal["admin", "analyst", "user"]] = None


class LogSourceCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    source_type: Literal["syslog", "firewall", "auth", "dns", "web_proxy", "endpoint"]
    host_or_ip: str = Field(..., min_length=2, max_length=120)
    ingest_protocol: str = Field(default="JSON/HTTPS", max_length=40)
    description: str = Field(default="", max_length=255)


class LogSourceStatusRequest(BaseModel):
    status: Literal["active", "paused"]


class RuleUpdateRequest(BaseModel):
    risk_threshold: Optional[int] = Field(default=None, ge=10, le=100)
    min_events_to_correlate: Optional[int] = Field(default=None, ge=1, le=20)
    time_window_minutes: Optional[int] = Field(default=None, ge=1, le=240)
    severity: Optional[Literal["low", "medium", "high", "critical"]] = None
    enabled: Optional[bool] = None
    description: Optional[str] = Field(default=None, max_length=500)


class PhishingCheckRequest(BaseModel):
    submission_type: Literal["email", "url", "domain"] = "url"
    target_value: str = Field(..., min_length=3, max_length=512)
    email_subject: str = Field(default="", max_length=255)
    email_body: str = Field(default="", max_length=4000)
    actor_user: Optional[str] = Field(default=None, max_length=120)
    device_name: Optional[str] = Field(default=None, max_length=120)


class IntrusionCheckRequest(BaseModel):
    source_id: Optional[int] = None
    actor_user: str = Field(default="unknown", max_length=120)
    device_name: str = Field(default="edge-gateway", max_length=120)
    source_ip: str = Field(default="192.168.10.25", max_length=64)
    dest_ip: str = Field(default="10.0.1.10", max_length=64)
    protocol_type: Literal["tcp", "udp", "icmp"] = "tcp"
    service: str = Field(default="http", max_length=40)
    duration: float = Field(default=1.0, ge=0.0)
    src_bytes: float = Field(default=512.0, ge=0.0)
    dst_bytes: float = Field(default=2048.0, ge=0.0)
    count: int = Field(default=12, ge=1)
    srv_count: int = Field(default=6, ge=1)
    serror_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    rerror_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    same_srv_rate: float = Field(default=0.8, ge=0.0, le=1.0)
    dst_host_count: int = Field(default=20, ge=1, le=255)
    failed_logins: int = Field(default=0, ge=0)
    port_scan_ratio: float = Field(default=0.0, ge=0.0, le=1.0)


class LogIngestRequest(BaseModel):
    source_id: Optional[int] = None
    actor_user: str = Field(default="system", max_length=120)
    device_name: str = Field(default="srv-app-01", max_length=120)
    source_ip: str = Field(default="10.14.2.15", max_length=64)
    dest_ip: str = Field(default="10.0.1.10", max_length=64)
    event_type: str = Field(default="auth_event", max_length=80)
    log_level: Literal["INFO", "WARN", "ERROR", "CRITICAL"] = "INFO"
    message: str = Field(..., min_length=3, max_length=2000)
    timestamp: Optional[datetime] = None
    # Behavioral / host telemetry features (auto-derived cleanly if omitted)
    failed_login_streak: Optional[int] = Field(default=None, ge=0)
    hour_of_day: Optional[int] = Field(default=None, ge=0, le=23)
    geo_velocity_kmh: Optional[float] = Field(default=None, ge=0.0)
    sudo_attempts: Optional[int] = Field(default=None, ge=0)
    bytes_out_mb: Optional[float] = Field(default=None, ge=0.0)
    is_new_device: Optional[int] = Field(default=None, ge=0, le=1)
    error_rate_5m: Optional[float] = Field(default=None, ge=0.0, le=1.0)


class UnifiedTelemetryIngestRequest(BaseModel):
    """Ingest optional multi-module event or coordinated attack simulation cleanly."""
    phishing: Optional[PhishingCheckRequest] = None
    intrusion: Optional[IntrusionCheckRequest] = None
    log_event: Optional[LogIngestRequest] = None


class IncidentActionRequest(BaseModel):
    status: Literal["open", "investigating", "resolved"]
    resolution_notes: str = Field(default="", max_length=2000)


class ReportGenerateRequest(BaseModel):
    report_title: str = Field(default="AegisAI Security Posture Report", min_length=3, max_length=180)
    report_type: str = Field(default="Executive Summary", max_length=60)
    period_days: int = Field(default=7, ge=1, le=90)
