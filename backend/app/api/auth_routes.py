from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, get_current_user
from app.core.security import create_access_token, verify_password
from app.db.database import get_db
from app.db.models import User
from app.ml.predictors import get_model_metrics
from app.schemas.schemas import LoginRequest, TokenResponse, UserOut
from app.services.audit import record_audit


router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == payload.username.strip()).first()
    ip = get_client_ip(request)

    if not user or not verify_password(payload.password, user.password_hash):
        record_audit(
            db,
            actor=user,
            action="LOGIN_FAILED",
            resource_type="auth",
            resource_id=payload.username.strip(),
            details=f"Invalid login attempt for username '{payload.username.strip()}'.",
            ip_address=ip,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    if not user.is_active:
        record_audit(
            db,
            actor=user,
            action="LOGIN_BLOCKED_INACTIVE",
            resource_type="auth",
            resource_id=user.username,
            details="Inactive account attempted sign-in.",
            ip_address=ip,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account is deactivated. Contact an administrator.",
        )

    user.last_login_at = datetime.now(timezone.utc).replace(tzinfo=None)
    record_audit(
        db,
        actor=user,
        action="LOGIN_SUCCESS",
        resource_type="auth",
        resource_id=str(user.id),
        details=f"User '{user.username}' ({user.role}) signed in via JWT.",
        ip_address=ip,
    )
    db.commit()
    db.refresh(user)

    token = create_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        full_name=user.full_name,
    )
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.get("/me", response_model=UserOut)
def me(current_user: User = Depends(get_current_user)):
    return UserOut.model_validate(current_user)


@router.get("/health")
def health(db: Session = Depends(get_db)):
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    return {
        "status": "ok" if db_ok else "degraded",
        "app": "AegisAI",
        "version": "1.1.0",
        "mptc_integrated": True,
        "database_connected": db_ok,
        "models": get_model_metrics(),
    }
