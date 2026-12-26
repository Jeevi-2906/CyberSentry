from datetime import datetime, timedelta, timezone
import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from app.config import settings
from app.database import get_db
from app.models import Officer, AuditLog

bearer_scheme = HTTPBearer(auto_error=False)
ALGORITHM = "HS256"

ROLE_DEFAULT_PERMS = {
    "supervisor": {"scan", "ingest", "verify", "approve_notice", "draft_notice", "monitor", "export", "view", "admin"},
    "investigator": {"scan", "ingest", "verify", "draft_notice", "monitor", "export", "view"},
    "analyst": {"view", "export"},
}


def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False


def create_access_token(officer: Officer) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.access_token_expire_minutes)
    payload = {
        "sub": str(officer.id),
        "username": officer.username,
        "role_code": officer.role_code,
        "exp": expire,
    }
    return jwt.encode(payload, settings.secret_key, algorithm=ALGORITHM)


def get_officer_permissions(officer: Officer) -> set[str]:
    if officer.permissions_json:
        return set(officer.permissions_json)
    return ROLE_DEFAULT_PERMS.get(officer.role_code or "investigator", {"view"})


def get_current_officer(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> Officer:
    if not credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication token required")
    try:
        payload = jwt.decode(credentials.credentials, settings.secret_key, algorithms=[ALGORITHM])
        officer_id = int(payload.get("sub", 0))
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired authentication token")
    officer = db.query(Officer).filter(Officer.id == officer_id, Officer.is_active == True).first()  # noqa: E712
    if not officer:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Officer not found or inactive")
    return officer


def require_permission(perm: str):
    def _dep(officer: Officer = Depends(get_current_officer)) -> Officer:
        perms = get_officer_permissions(officer)
        if perm not in perms and "admin" not in perms:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{officer.role_code}' lacks required permission: '{perm}'",
            )
        return officer
    return _dep


def record_audit_log(
    db: Session,
    officer: Officer | None,
    action: str,
    target_type: str | None = None,
    target_id: str | None = None,
    details: dict | None = None,
    ip_address: str | None = None,
) -> None:
    db.add(AuditLog(
        officer_id=officer.id if officer else None,
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        details_json=details,
        ip_address=ip_address,
    ))
