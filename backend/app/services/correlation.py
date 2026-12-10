from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.db.models import Alert, DetectionRule, Incident


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def severity_from_risk(risk_score: int) -> str:
    if risk_score >= 85:
        return "critical"
    if risk_score >= 65:
        return "high"
    if risk_score >= 40:
        return "medium"
    return "low"


def _clean_anchor(val: str) -> str:
    cleaned = (val or "").strip()
    if cleaned.lower() in ("", "unknown", "system", "n/a", "none"):
        return ""
    return cleaned


def resolve_rule(db: Session, module_name: str, attack_type: str) -> Optional[DetectionRule]:
    rules = (
        db.query(DetectionRule)
        .filter(DetectionRule.module_name == module_name, DetectionRule.enabled.is_(True))
        .all()
    )
    for r in rules:
        if r.attack_type.lower() in attack_type.lower() or attack_type.lower() in r.attack_type.lower():
            return r
    return rules[0] if rules else None


def resolve_correlation_rule(db: Session) -> Tuple[int, int]:
    corr_rule = (
        db.query(DetectionRule)
        .filter(DetectionRule.module_name == "correlation", DetectionRule.enabled.is_(True))
        .first()
    )
    if corr_rule:
        return max(5, int(corr_rule.time_window_minutes)), max(2, int(corr_rule.min_events_to_correlate))
    return 30, 2


def correlate_and_store_detection(
    db: Session,
    *,
    module_name: str,
    attack_type: str,
    risk_score: int,
    confidence: int,
    title: str,
    short_reason: str,
    actor_user: str = "",
    device_name: str = "",
    source_ip: str = "",
    evidence: Optional[Dict[str, Any]] = None,
    source_id: Optional[int] = None,
    raw_log_id: Optional[int] = None,
    detected_at: Optional[datetime] = None,
) -> Tuple[Alert, Optional[Incident]]:
    """
    Stores an AI alert (obeying Admin detection rule thresholds) and runs real-time
    cross-module correlation by (actor_user, device_name, source_ip, time_window).
    Combines related small warnings into one prioritized Incident with unified risk score & narrative.
    """
    ts = detected_at or utc_now()
    rule = resolve_rule(db, module_name, attack_type)
    min_threshold = int(rule.risk_threshold) if rule else 45

    sev = severity_from_risk(risk_score)
    alert = Alert(
        source_id=source_id,
        raw_log_id=raw_log_id,
        module_name=module_name,
        attack_type=attack_type,
        severity=sev,
        risk_score=risk_score,
        confidence=confidence,
        title=title[:200],
        short_reason=short_reason[:500],
        actor_user=(actor_user or "")[:120],
        device_name=(device_name or "")[:120],
        source_ip=(source_ip or "")[:64],
        evidence_json=evidence or {},
        status="open" if risk_score >= min_threshold else "resolved",
        detected_at=ts,
    )
    db.add(alert)
    db.flush()

    # Do not escalate clean/benign telemetry below configured threshold
    if risk_score < min_threshold or attack_type in ("Benign", "Normal"):
        return alert, None

    window_mins, min_to_correlate = resolve_correlation_rule(db)
    window_start = ts - timedelta(minutes=window_mins)

    u_anchor = _clean_anchor(actor_user)
    d_anchor = _clean_anchor(device_name)
    ip_anchor = _clean_anchor(source_ip)

    anchor_filters = []
    if u_anchor:
        anchor_filters.append(Incident.affected_user == u_anchor)
    if d_anchor:
        anchor_filters.append(Incident.affected_device == d_anchor)
    if ip_anchor and ip_anchor not in ("127.0.0.1", "0.0.0.0"):
        anchor_filters.append(Incident.source_ip == ip_anchor)

    incident: Optional[Incident] = None
    if anchor_filters:
        incident = (
            db.query(Incident)
            .filter(
                Incident.status != "resolved",
                Incident.last_seen >= window_start,
                or_(*anchor_filters),
            )
            .order_by(Incident.last_seen.desc())
            .first()
        )

    timeline_entry = {
        "alert_id": alert.id,
        "timestamp": ts.isoformat() + "Z",
        "module": module_name,
        "attack_type": attack_type,
        "risk_score": risk_score,
        "title": title,
        "reason": short_reason,
    }

    if incident:
        alert.incident_id = incident.id
        alert.status = "correlated"

        modules = list(incident.correlated_modules_json or [])
        if module_name not in modules:
            modules.append(module_name)

        timeline = list(incident.timeline_json or [])
        timeline.append(timeline_entry)
        timeline.sort(key=lambda item: item.get("timestamp", ""))

        incident.correlated_modules_json = modules
        incident.timeline_json = timeline
        incident.alert_count = int(incident.alert_count or 1) + 1
        incident.last_seen = max(incident.last_seen, ts)
        if u_anchor and not incident.affected_user:
            incident.affected_user = u_anchor
        if d_anchor and not incident.affected_device:
            incident.affected_device = d_anchor
        if ip_anchor and not incident.source_ip:
            incident.source_ip = ip_anchor

        base_max = max(int(incident.risk_score or 0), risk_score)
        diversity_bonus = (len(modules) - 1) * 14
        volume_bonus = min(12, (incident.alert_count - 1) * 3)
        combined_risk = min(99, base_max + diversity_bonus + volume_bonus)
        incident.risk_score = combined_risk
        incident.severity = severity_from_risk(combined_risk)

        if len(modules) >= 2:
            incident.primary_attack_type = "Multi-Stage Attack"
            target_desc = " / ".join(x for x in [incident.affected_user, incident.affected_device, incident.source_ip] if x)
            stages = " -> ".join(dict.fromkeys(str(t.get("attack_type")) for t in timeline))
            incident.title = f"Correlated {len(modules)}-Module Intrusion ({target_desc or 'Asset Cluster'})"
            incident.short_reason = (
                f"Correlated {incident.alert_count} alerts across {', '.join(modules)} within {window_mins}m "
                f"for {target_desc or 'shared entity'}: {stages}."
            )[:500]
        else:
            incident.short_reason = (
                f"{incident.alert_count} correlated {attack_type} alerts linked within {window_mins}m: {short_reason}"
            )[:500]

        db.flush()
        return alert, incident

    # Check if earlier unlinked open alerts match same anchor within time window
    alert_filters = []
    if u_anchor:
        alert_filters.append(Alert.actor_user == u_anchor)
    if d_anchor:
        alert_filters.append(Alert.device_name == d_anchor)
    if ip_anchor and ip_anchor not in ("127.0.0.1", "0.0.0.0"):
        alert_filters.append(Alert.source_ip == ip_anchor)

    related_open: List[Alert] = []
    if alert_filters:
        related_open = (
            db.query(Alert)
            .filter(
                Alert.id != alert.id,
                Alert.incident_id.is_(None),
                Alert.status == "open",
                Alert.detected_at >= window_start,
                or_(*alert_filters),
            )
            .order_by(Alert.detected_at.asc())
            .all()
        )

    cluster_alerts = related_open + [alert]
    should_create_incident = len(cluster_alerts) >= min_to_correlate or risk_score >= 68

    if should_create_incident:
        distinct_modules = list(dict.fromkeys(a.module_name for a in cluster_alerts))
        timeline = [
            {
                "alert_id": a.id,
                "timestamp": a.detected_at.isoformat() + "Z",
                "module": a.module_name,
                "attack_type": a.attack_type,
                "risk_score": a.risk_score,
                "title": a.title,
                "reason": a.short_reason,
            }
            for a in cluster_alerts
        ]
        max_risk = max(a.risk_score for a in cluster_alerts)
        diversity_bonus = (len(distinct_modules) - 1) * 14
        volume_bonus = min(12, (len(cluster_alerts) - 1) * 3)
        unified_risk = min(99, max_risk + diversity_bonus + volume_bonus)
        target_desc = " / ".join(x for x in [u_anchor, d_anchor, ip_anchor] if x) or "Detected Asset"

        if len(distinct_modules) >= 2:
            primary_type = "Multi-Stage Attack"
            inc_title = f"Correlated {len(distinct_modules)}-Module Threat ({target_desc})"
            stages = " -> ".join(dict.fromkeys(a.attack_type for a in cluster_alerts))
            inc_reason = (
                f"Linked {len(cluster_alerts)} alerts across {', '.join(distinct_modules)} for {target_desc}: {stages}."
            )[:500]
        else:
            primary_type = attack_type
            inc_title = f"{attack_type} Incident ({target_desc})"
            inc_reason = short_reason[:500]

        inc_count = db.query(Incident).count() + 1
        incident = Incident(
            incident_code=f"INC-{ts.strftime('%Y')}-{inc_count:04d}",
            title=inc_title[:200],
            primary_attack_type=primary_type,
            risk_score=unified_risk,
            severity=severity_from_risk(unified_risk),
            status="open",
            correlated_modules_json=distinct_modules,
            alert_count=len(cluster_alerts),
            affected_user=u_anchor,
            affected_device=d_anchor,
            source_ip=ip_anchor,
            short_reason=inc_reason,
            timeline_json=timeline,
            first_seen=min(a.detected_at for a in cluster_alerts),
            last_seen=max(a.detected_at for a in cluster_alerts),
        )
        db.add(incident)
        db.flush()

        for a in cluster_alerts:
            a.incident_id = incident.id
            a.status = "correlated"
        db.flush()

    return alert, incident
