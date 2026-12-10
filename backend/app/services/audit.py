from typing import Optional
from sqlalchemy.orm import Session

from app.db.models import AuditLog, User


def record_audit(
    db: Session,
    actor: Optional[User],
    action: str,
    resource_type: str,
    resource_id: str = "",
    details: str = "",
    ip_address: str = "127.0.0.1",
) -> AuditLog:
    entry = AuditLog(
        actor_user_id=actor.id if actor else None,
        actor_username=actor.username if actor else "system",
        actor_role=actor.role if actor else "system",
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        details=details[:500],
        ip_address=ip_address[:64],
    )
    db.add(entry)
    return entry
