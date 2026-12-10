import csv
import io
from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_roles
from app.core.security import hash_password
from app.db.database import get_db
from app.db.models import (
    Alert,
    AuditLog,
    DetectionRule,
    Incident,
    LogSource,
    PhishingSubmission,
    RawLog,
    SecurityReport,
    User,
)
from app.ml.predictors import get_model_metrics
from app.schemas.schemas import (
    LogSourceCreateRequest,
    LogSourceStatusRequest,
    ReportGenerateRequest,
    RuleUpdateRequest,
    UserCreateRequest,
    UserOut,
    UserStatusUpdateRequest,
)
from app.services.audit import record_audit
from app.services.mptc_watchdog import rebaseline_mptc_files


router = APIRouter(prefix="/api/admin", tags=["Administrator Control"])


def _safe_csv(value: object) -> str:
    s = str(value if value is not None else "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


# --- Log Sources ---
@router.get("/sources")
def list_sources(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    rows = db.query(LogSource).order_by(LogSource.created_at.desc()).all()
    return [
        {
            "id": s.id,
            "name": s.name,
            "source_type": s.source_type,
            "host_or_ip": s.host_or_ip,
            "ingest_protocol": s.ingest_protocol,
            "description": s.description,
            "status": s.status,
            "events_ingested": s.events_ingested,
            "last_event_at": (s.last_event_at.isoformat() + "Z") if s.last_event_at else None,
            "created_at": s.created_at.isoformat() + "Z",
        }
        for s in rows
    ]


@router.post("/sources", status_code=status.HTTP_201_CREATED)
def create_source(
    payload: LogSourceCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    src = LogSource(
        name=payload.name.strip(),
        source_type=payload.source_type,
        host_or_ip=payload.host_or_ip.strip(),
        ingest_protocol=payload.ingest_protocol.strip(),
        description=payload.description.strip(),
        status="active",
        created_by_id=current_user.id,
    )
    db.add(src)
    db.flush()
    record_audit(
        db,
        actor=current_user,
        action="LOG_SOURCE_ADDED",
        resource_type="log_source",
        resource_id=str(src.id),
        details=f"Added {src.source_type} source '{src.name}' ({src.host_or_ip}).",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(src)
    return {
        "id": src.id,
        "name": src.name,
        "source_type": src.source_type,
        "host_or_ip": src.host_or_ip,
        "ingest_protocol": src.ingest_protocol,
        "description": src.description,
        "status": src.status,
        "events_ingested": src.events_ingested,
        "created_at": src.created_at.isoformat() + "Z",
    }


@router.patch("/sources/{source_id}")
def update_source_status(
    source_id: int,
    payload: LogSourceStatusRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    src = db.query(LogSource).filter(LogSource.id == source_id).first()
    if not src:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Log source not found.")
    old_status = src.status
    src.status = payload.status
    record_audit(
        db,
        actor=current_user,
        action="LOG_SOURCE_STATUS_CHANGED",
        resource_type="log_source",
        resource_id=str(src.id),
        details=f"Source '{src.name}': {old_status} -> {payload.status}.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"id": src.id, "name": src.name, "status": src.status}


# --- User Management ---
@router.get("/users")
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    users = db.query(User).order_by(User.created_at.asc()).all()
    return [UserOut.model_validate(u) for u in users]


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    uname = payload.username.strip().lower()
    email = payload.email.strip().lower()
    exists = db.query(User).filter(or_(User.username == uname, User.email == email)).first()
    if exists:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with that username or email already exists.",
        )

    user = User(
        username=uname,
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    db.flush()
    record_audit(
        db,
        actor=current_user,
        action="USER_CREATED",
        resource_type="user",
        resource_id=str(user.id),
        details=f"Created {user.role} account '{user.username}' ({user.email}).",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(user)
    return UserOut.model_validate(user)


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    payload: UserStatusUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    if user.id == current_user.id and payload.is_active is False:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="You cannot deactivate your own account.")
    if user.id == current_user.id and payload.role and payload.role != "admin":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="You cannot demote your own admin role.")

    changes = []
    if payload.is_active is not None and payload.is_active != user.is_active:
        user.is_active = payload.is_active
        changes.append(f"active={payload.is_active}")
    if payload.role is not None and payload.role != user.role:
        changes.append(f"role={user.role}->{payload.role}")
        user.role = payload.role

    record_audit(
        db,
        actor=current_user,
        action="USER_UPDATED",
        resource_type="user",
        resource_id=str(user.id),
        details=f"Updated user '{user.username}': {', '.join(changes) or 'no changes'}.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(user)
    return UserOut.model_validate(user)


# --- Detection Rules & Thresholds ---
@router.get("/rules")
def list_rules(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    rules = db.query(DetectionRule).order_by(DetectionRule.id.asc()).all()
    return [
        {
            "id": r.id,
            "rule_code": r.rule_code,
            "name": r.name,
            "module_name": r.module_name,
            "attack_type": r.attack_type,
            "risk_threshold": r.risk_threshold,
            "min_events_to_correlate": r.min_events_to_correlate,
            "time_window_minutes": r.time_window_minutes,
            "severity": r.severity,
            "enabled": r.enabled,
            "description": r.description,
            "updated_at": r.updated_at.isoformat() + "Z",
        }
        for r in rules
    ]


@router.patch("/rules/{rule_id}")
def update_rule(
    rule_id: int,
    payload: RuleUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection rule not found.")

    diffs = []
    if payload.risk_threshold is not None and payload.risk_threshold != rule.risk_threshold:
        diffs.append(f"threshold {rule.risk_threshold}->{payload.risk_threshold}")
        rule.risk_threshold = payload.risk_threshold
    if payload.min_events_to_correlate is not None and payload.min_events_to_correlate != rule.min_events_to_correlate:
        diffs.append(f"min_events {rule.min_events_to_correlate}->{payload.min_events_to_correlate}")
        rule.min_events_to_correlate = payload.min_events_to_correlate
    if payload.time_window_minutes is not None and payload.time_window_minutes != rule.time_window_minutes:
        diffs.append(f"window {rule.time_window_minutes}m->{payload.time_window_minutes}m")
        rule.time_window_minutes = payload.time_window_minutes
    if payload.severity is not None and payload.severity != rule.severity:
        diffs.append(f"severity {rule.severity}->{payload.severity}")
        rule.severity = payload.severity
    if payload.enabled is not None and payload.enabled != rule.enabled:
        diffs.append(f"enabled {rule.enabled}->{payload.enabled}")
        rule.enabled = payload.enabled
    if payload.description is not None:
        rule.description = payload.description.strip()

    rule.updated_by_id = current_user.id
    record_audit(
        db,
        actor=current_user,
        action="RULE_UPDATED",
        resource_type="detection_rule",
        resource_id=rule.rule_code,
        details=f"Modified {rule.rule_code}: {', '.join(diffs) or 'description updated'}.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(rule)
    return {
        "id": rule.id,
        "rule_code": rule.rule_code,
        "name": rule.name,
        "module_name": rule.module_name,
        "attack_type": rule.attack_type,
        "risk_threshold": rule.risk_threshold,
        "min_events_to_correlate": rule.min_events_to_correlate,
        "time_window_minutes": rule.time_window_minutes,
        "severity": rule.severity,
        "enabled": rule.enabled,
        "description": rule.description,
        "updated_at": rule.updated_at.isoformat() + "Z",
    }


# --- Security Reports & Audit Trail ---
@router.get("/reports")
def list_reports(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    rows = db.query(SecurityReport).order_by(SecurityReport.created_at.desc()).limit(30).all()
    return [
        {
            "id": r.id,
            "report_title": r.report_title,
            "report_type": r.report_type,
            "period_days": r.period_days,
            "summary": r.summary_json or {},
            "created_at": r.created_at.isoformat() + "Z",
        }
        for r in rows
    ]


@router.post("/reports", status_code=status.HTTP_201_CREATED)
def generate_report(
    payload: ReportGenerateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    since = (datetime.now(timezone.utc) - timedelta(days=payload.period_days)).replace(tzinfo=None)
    alerts_cnt = db.query(Alert).filter(Alert.detected_at >= since).count()
    inc_cnt = db.query(Incident).filter(Incident.first_seen >= since).count()
    resolved_cnt = db.query(Incident).filter(Incident.first_seen >= since, Incident.status == "resolved").count()
    phish_dangerous = (
        db.query(PhishingSubmission)
        .filter(PhishingSubmission.created_at >= since, PhishingSubmission.verdict == "dangerous")
        .count()
    )
    attack_breakdown = {
        at: int(cnt)
        for at, cnt in db.query(Alert.attack_type, func.count(Alert.id))
        .filter(Alert.detected_at >= since)
        .group_by(Alert.attack_type)
        .all()
    }
    avg_risk = db.query(func.avg(Incident.risk_score)).filter(Incident.first_seen >= since).scalar()

    summary = {
        "period_days": payload.period_days,
        "total_alerts": alerts_cnt,
        "correlated_incidents": inc_cnt,
        "resolved_incidents": resolved_cnt,
        "open_incidents": max(0, inc_cnt - resolved_cnt),
        "dangerous_phishing_blocked": phish_dangerous,
        "average_incident_risk": round(float(avg_risk or 0.0), 1),
        "attack_type_breakdown": attack_breakdown,
        "active_sources": db.query(LogSource).filter(LogSource.status == "active").count(),
        "total_raw_logs": db.query(RawLog).filter(RawLog.timestamp >= since).count(),
        "ml_models": get_model_metrics(),
    }

    report = SecurityReport(
        report_title=payload.report_title.strip(),
        report_type=payload.report_type.strip(),
        generated_by_id=current_user.id,
        period_days=payload.period_days,
        summary_json=summary,
    )
    db.add(report)
    db.flush()
    record_audit(
        db,
        actor=current_user,
        action="REPORT_GENERATED",
        resource_type="security_report",
        resource_id=str(report.id),
        details=f"Generated '{report.report_title}' covering last {payload.period_days} day(s).",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(report)
    return {
        "id": report.id,
        "report_title": report.report_title,
        "report_type": report.report_type,
        "period_days": report.period_days,
        "summary": report.summary_json,
        "created_at": report.created_at.isoformat() + "Z",
    }


@router.get("/reports/{report_id}/csv")
def export_report_csv(
    report_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    report = db.query(SecurityReport).filter(SecurityReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    incidents = db.query(Incident).order_by(Incident.risk_score.desc()).limit(100).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Report Title", _safe_csv(report.report_title)])
    writer.writerow(["Generated At (UTC)", report.created_at.isoformat()])
    writer.writerow([])
    writer.writerow(["Incident Code", "Primary Attack Type", "Severity", "Risk Score", "Status", "Affected User", "Device", "Source IP", "Short Reason"])
    for inc in incidents:
        writer.writerow([
            _safe_csv(inc.incident_code),
            _safe_csv(inc.primary_attack_type),
            _safe_csv(inc.severity),
            inc.risk_score,
            _safe_csv(inc.status),
            _safe_csv(inc.affected_user),
            _safe_csv(inc.affected_device),
            _safe_csv(inc.source_ip),
            _safe_csv(inc.short_reason),
        ])

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="aegisai-report-{report.id}.csv"'},
    )


@router.get("/audit-logs")
def admin_audit_logs(
    action: Optional[str] = None,
    actor_role: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = Query(default=120, ge=1, le=300),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    query = db.query(AuditLog)
    if action:
        query = query.filter(AuditLog.action == action)
    if actor_role:
        query = query.filter(AuditLog.actor_role == actor_role)
    if q and q.strip():
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(
                AuditLog.actor_username.ilike(like),
                AuditLog.action.ilike(like),
                AuditLog.details.ilike(like),
                AuditLog.resource_id.ilike(like),
            )
        )
    rows = query.order_by(AuditLog.created_at.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "actor_username": r.actor_username,
            "actor_role": r.actor_role,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "details": r.details,
            "ip_address": r.ip_address,
            "created_at": r.created_at.isoformat() + "Z",
        }
        for r in rows
    ]


@router.post("/mptc/rebaseline")
def admin_rebaseline_mptc_files(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    return rebaseline_mptc_files(db, actor=current_user, ip_address=get_client_ip(request))
