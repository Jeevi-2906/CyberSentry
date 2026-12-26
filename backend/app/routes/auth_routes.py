from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import Officer
from app.schemas import LoginRequest, TokenResponse, OfficerResponse
from app.utils.auth import (
    verify_password,
    create_access_token,
    get_current_officer,
    get_officer_permissions,
    record_audit_log,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _to_officer_resp(officer: Officer) -> OfficerResponse:
    return OfficerResponse(
        id=officer.id,
        username=officer.username,
        full_name=officer.full_name,
        badge_number=officer.badge_number,
        role=officer.role,
        role_code=officer.role_code or "investigator",
        department=officer.department,
        permissions=sorted(get_officer_permissions(officer)),
        is_demo=bool(officer.is_demo),
    )


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    officer = db.query(Officer).filter(Officer.username == payload.username.strip(), Officer.is_active == True).first()  # noqa: E712
    if not officer or not verify_password(payload.password, officer.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid officer credentials")

    token = create_access_token(officer)
    record_audit_log(
        db,
        officer,
        "officer_login",
        "officer",
        officer.username,
        {"role_code": officer.role_code},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return TokenResponse(access_token=token, officer=_to_officer_resp(officer))


@router.get("/me", response_model=OfficerResponse)
def get_me(officer: Officer = Depends(get_current_officer)):
    return _to_officer_resp(officer)


@router.post("/logout")
def logout(officer: Officer = Depends(get_current_officer), db: Session = Depends(get_db)):
    record_audit_log(db, officer, "officer_logout", "officer", officer.username)
    db.commit()
    return {"message": f"Session closed for {officer.username}"}
