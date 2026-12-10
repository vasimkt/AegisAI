from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api.analyst_routes import _serialize_alert, _serialize_incident
from app.api.deps import get_client_ip, require_roles
from app.db.database import get_db
from app.db.models import (
    Alert,
    Incident,
    LogSource,
    RawLog,
    SecurityAdvisory,
    User,
    WebsiteFileBaseline,
)
from app.schemas.schemas import IncidentActionRequest
from app.services.audit import record_audit
from app.services.mptc_watchdog import get_mptc_live_snapshot, run_mptc_watchdog_cycle


router = APIRouter(prefix="/api/monitor", tags=["MPTC Integrated Watchdog & Mobile SOC"])


@router.get("/overview")
def monitor_overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    total_alerts = db.query(Alert).count()
    open_alerts = db.query(Alert).filter(Alert.status.in_(["open", "correlated"])).count()
    open_incidents = db.query(Incident).filter(Incident.status != "resolved").count()
    critical_incidents = (
        db.query(Incident)
        .filter(Incident.status != "resolved", Incident.severity.in_(["high", "critical"]))
        .count()
    )
    total_logs = db.query(RawLog).count()
    active_sources = db.query(LogSource).filter(LogSource.status == "active").count()
    avg_risk = db.query(func.avg(Incident.risk_score)).filter(Incident.status != "resolved").scalar()

    attack_groups = (
        db.query(Alert.attack_type, func.count(Alert.id), func.max(Alert.risk_score))
        .group_by(Alert.attack_type)
        .order_by(func.count(Alert.id).desc())
        .limit(10)
        .all()
    )
    module_groups = db.query(Alert.module_name, func.count(Alert.id)).group_by(Alert.module_name).all()
    top_incidents = (
        db.query(Incident)
        .order_by(Incident.risk_score.desc(), Incident.last_seen.desc())
        .limit(8)
        .all()
    )

    latest_alert_id = db.query(func.max(Alert.id)).scalar() or 0
    mptc_snapshot = get_mptc_live_snapshot(db)

    return {
        "viewer": {
            "id": current_user.id,
            "username": current_user.username,
            "full_name": current_user.full_name,
            "role": current_user.role,
        },
        "latest_alert_id": int(latest_alert_id),
        "kpis": {
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "open_incidents": open_incidents,
            "critical_high_incidents": critical_incidents,
            "total_logs": total_logs,
            "active_sources": active_sources,
            "avg_open_incident_risk": round(float(avg_risk or 0.0), 1),
        },
        "alerts_by_attack_type": [
            {"attack_type": at, "count": int(cnt), "max_risk": int(mr or 0)}
            for at, cnt, mr in attack_groups
        ],
        "alerts_by_module": [
            {"module_name": mod, "count": int(cnt)}
            for mod, cnt in module_groups
        ],
        "top_incidents": [_serialize_incident(i) for i in top_incidents],
        "mptc": mptc_snapshot,
    }


@router.get("/alerts")
def monitor_alerts(
    since_id: int = Query(default=0, ge=0),
    module_name: Optional[str] = None,
    severity: Optional[str] = None,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    q: Optional[str] = None,
    limit: int = Query(default=80, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    max_id = int(db.query(func.max(Alert.id)).scalar() or 0)
    query = db.query(Alert)
    if since_id > 0:
        if since_id > max_id:
            # Server DB was re-initialized cleanly; catch only alerts from the last 30s
            recent_cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=30)
            query = query.filter(Alert.detected_at >= recent_cutoff)
        else:
            query = query.filter(Alert.id > since_id)
    if module_name:
        query = query.filter(Alert.module_name == module_name)
    if severity:
        query = query.filter(Alert.severity == severity)
    if status_filter:
        query = query.filter(Alert.status == status_filter)
    if q and q.strip():
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(
                Alert.title.ilike(like),
                Alert.attack_type.ilike(like),
                Alert.short_reason.ilike(like),
                Alert.actor_user.ilike(like),
                Alert.device_name.ilike(like),
                Alert.source_ip.ilike(like),
            )
        )

    rows = query.order_by(Alert.id.desc()).limit(limit).all()
    return {
        "latest_alert_id": max_id,
        "total": len(rows),
        "items": [_serialize_alert(r) for r in rows],
    }


@router.get("/incidents")
def monitor_incidents(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = None,
    q: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    query = db.query(Incident)
    if status_filter:
        query = query.filter(Incident.status == status_filter)
    if severity:
        query = query.filter(Incident.severity == severity)
    if q and q.strip():
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(
                Incident.incident_code.ilike(like),
                Incident.title.ilike(like),
                Incident.short_reason.ilike(like),
                Incident.affected_user.ilike(like),
                Incident.affected_device.ilike(like),
                Incident.primary_attack_type.ilike(like),
            )
        )
    rows = query.order_by(Incident.last_seen.desc(), Incident.id.desc()).limit(100).all()
    return {
        "total": len(rows),
        "items": [_serialize_incident(r) for r in rows],
    }


@router.patch("/incidents/{incident_id}")
def monitor_update_incident(
    incident_id: int,
    payload: IncidentActionRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    old_status = inc.status
    inc.status = payload.status
    inc.assigned_analyst_id = current_user.id
    if payload.resolution_notes.strip():
        inc.resolution_notes = payload.resolution_notes.strip()

    if payload.status == "resolved":
        inc.resolved_at = datetime.now(timezone.utc).replace(tzinfo=None)
        for a in inc.alerts:
            a.status = "resolved"
        action_name = "INCIDENT_RESOLVED"
    else:
        inc.resolved_at = None
        action_name = "INCIDENT_INVESTIGATE"

    timeline = list(inc.timeline_json or [])
    timeline.append({
        "timestamp": datetime.now(timezone.utc).replace(tzinfo=None).isoformat() + "Z",
        "module": f"soc_{current_user.role}",
        "attack_type": f"Status -> {payload.status.upper()}",
        "risk_score": inc.risk_score,
        "title": f"{current_user.role.title()} '{current_user.username}' updated status ({old_status} -> {payload.status})",
        "reason": payload.resolution_notes.strip() or f"Incident moved to {payload.status}.",
    })
    inc.timeline_json = timeline

    record_audit(
        db,
        actor=current_user,
        action=action_name,
        resource_type="incident",
        resource_id=inc.incident_code,
        details=f"{inc.incident_code}: {old_status} -> {payload.status}. {payload.resolution_notes.strip()[:180]}",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(inc)
    return _serialize_incident(inc)


@router.get("/logs")
def monitor_website_logs(
    device_name: Optional[str] = None,
    log_level: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=250),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    query = db.query(RawLog)
    if device_name:
        query = query.filter(RawLog.device_name == device_name)
    if log_level:
        query = query.filter(RawLog.log_level == log_level)
    if q and q.strip():
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(
                RawLog.message.ilike(like),
                RawLog.actor_user.ilike(like),
                RawLog.device_name.ilike(like),
                RawLog.source_ip.ilike(like),
                RawLog.event_type.ilike(like),
            )
        )
    logs = query.order_by(RawLog.timestamp.desc(), RawLog.id.desc()).limit(limit).all()
    return {
        "total": len(logs),
        "items": [
            {
                "id": l.id,
                "source_id": l.source_id,
                "timestamp": l.timestamp.isoformat() + "Z",
                "actor_user": l.actor_user,
                "device_name": l.device_name,
                "source_ip": l.source_ip,
                "event_type": l.event_type,
                "log_level": l.log_level,
                "message": l.message,
                "payload": l.payload_json or {},
            }
            for l in logs
        ],
    }


@router.get("/files")
def monitor_website_files(
    only_issues: bool = False,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    query = db.query(WebsiteFileBaseline)
    if only_issues:
        query = query.filter(WebsiteFileBaseline.status != "baseline")
    rows = query.order_by(WebsiteFileBaseline.status.desc(), WebsiteFileBaseline.rel_path.asc()).limit(250).all()
    return {
        "total": len(rows),
        "items": [
            {
                "id": r.id,
                "rel_path": r.rel_path,
                "sha256_hash": r.sha256_hash,
                "file_size": r.file_size,
                "status": r.status,
                "last_checked_at": r.last_checked_at.isoformat() + "Z",
            }
            for r in rows
        ],
    }


@router.post("/advisories/{check_code}/acknowledge")
def acknowledge_advisory(
    check_code: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    adv = db.query(SecurityAdvisory).filter(SecurityAdvisory.check_code == check_code).first()
    if not adv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security advisory check not found.")

    adv.status = "acknowledged"
    adv.acknowledged_by_id = current_user.id
    adv.acknowledged_at = datetime.now(timezone.utc).replace(tzinfo=None)
    record_audit(
        db,
        actor=current_user,
        action="ADVISORY_ACKNOWLEDGED",
        resource_type="security_advisory",
        resource_id=check_code,
        details=f"{current_user.username} acknowledged advisory '{adv.title}'.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"check_code": adv.check_code, "status": adv.status}


@router.post("/scan-now")
def trigger_manual_scan(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "analyst")),
):
    result = run_mptc_watchdog_cycle(db, trigger="manual", triggered_by=current_user)
    return {
        "scan": result,
        "snapshot": get_mptc_live_snapshot(db),
    }
