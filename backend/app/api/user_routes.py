from typing import Any, Dict
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_roles
from app.db.database import get_db
from app.db.models import LogSource, PhishingSubmission, RawLog, User
from app.ml.predictors import predict_phishing
from app.schemas.schemas import PhishingCheckRequest
from app.services.audit import record_audit
from app.services.correlation import correlate_and_store_detection


router = APIRouter(prefix="/api/user", tags=["User Phishing Checker"])


@router.post("/phishing-check")
def check_phishing(
    payload: PhishingCheckRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("user")),
) -> Dict[str, Any]:
    pred = predict_phishing(
        submission_type=payload.submission_type,
        target_value=payload.target_value,
        email_subject=payload.email_subject,
        email_body=payload.email_body,
    )

    actor_user = (payload.actor_user or current_user.username).strip()
    device_name = (payload.device_name or "USER-PORTAL-WEB").strip()
    client_ip = get_client_ip(request)

    dns_source = db.query(LogSource).filter(LogSource.source_type == "dns").first()
    raw_log = RawLog(
        source_id=dns_source.id if dns_source else None,
        actor_user=actor_user,
        device_name=device_name,
        source_ip=client_ip,
        dest_ip="mail-url-scanner",
        event_type=f"phishing_{payload.submission_type}_check",
        log_level="CRITICAL" if pred["verdict"] == "dangerous" else ("WARN" if pred["verdict"] == "suspicious" else "INFO"),
        message=f"Phishing scan ({payload.submission_type}) on '{payload.target_value[:160]}' -> {pred['verdict'].upper()} ({pred['risk_score']}/100)",
        payload_json=pred,
    )
    db.add(raw_log)
    if dns_source:
        dns_source.events_ingested = int(dns_source.events_ingested or 0) + 1
        dns_source.last_event_at = raw_log.timestamp
    db.flush()

    linked_alert = None
    linked_incident = None
    if pred["verdict"] != "safe":
        linked_alert, linked_incident = correlate_and_store_detection(
            db,
            module_name="phishing",
            attack_type="Phishing",
            risk_score=pred["risk_score"],
            confidence=pred["confidence"],
            title=f"{pred['verdict'].title()} {payload.submission_type}: {payload.target_value[:120]}",
            short_reason="; ".join(pred["reasons"][:2]),
            actor_user=actor_user,
            device_name=device_name,
            source_ip=client_ip,
            evidence=pred["evidence"],
            source_id=dns_source.id if dns_source else None,
            raw_log_id=raw_log.id,
        )

    submission = PhishingSubmission(
        submitted_by_user_id=current_user.id,
        submission_type=payload.submission_type,
        target_value=payload.target_value,
        email_subject=payload.email_subject,
        email_body=payload.email_body,
        verdict=pred["verdict"],
        risk_score=pred["risk_score"],
        confidence=pred["confidence"],
        reasons_json=pred["reasons"],
        linked_alert_id=linked_alert.id if linked_alert else None,
    )
    db.add(submission)
    db.flush()

    record_audit(
        db,
        actor=current_user,
        action="PHISHING_CHECK",
        resource_type="phishing_submission",
        resource_id=str(submission.id),
        details=f"Checked {payload.submission_type} '{payload.target_value[:100]}' -> {pred['verdict']} (risk {pred['risk_score']}).",
        ip_address=client_ip,
    )
    db.commit()
    db.refresh(submission)

    return {
        "submission": {
            "id": submission.id,
            "submission_type": submission.submission_type,
            "target_value": submission.target_value,
            "email_subject": submission.email_subject,
            "verdict": submission.verdict,
            "is_safe": submission.verdict == "safe",
            "risk_score": submission.risk_score,
            "confidence": submission.confidence,
            "reasons": submission.reasons_json,
            "created_at": submission.created_at.isoformat() + "Z",
        },
        "alert_id": linked_alert.id if linked_alert else None,
        "correlated_incident": {
            "id": linked_incident.id,
            "incident_code": linked_incident.incident_code,
            "risk_score": linked_incident.risk_score,
            "short_reason": linked_incident.short_reason,
        } if linked_incident else None,
    }


@router.get("/submissions")
def list_my_submissions(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("user")),
):
    rows = (
        db.query(PhishingSubmission)
        .filter(PhishingSubmission.submitted_by_user_id == current_user.id)
        .order_by(PhishingSubmission.created_at.desc())
        .limit(50)
        .all()
    )
    return [
        {
            "id": r.id,
            "submission_type": r.submission_type,
            "target_value": r.target_value,
            "email_subject": r.email_subject,
            "verdict": r.verdict,
            "risk_score": r.risk_score,
            "confidence": r.confidence,
            "reasons": r.reasons_json or [],
            "linked_alert_id": r.linked_alert_id,
            "created_at": r.created_at.isoformat() + "Z",
        }
        for r in rows
    ]
