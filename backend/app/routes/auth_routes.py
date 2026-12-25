from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import Officer
from app.schemas import LoginRequest, TokenResponse, OfficerResponse
from app.utils.auth import verify_password, create_access_token, get_current_officer

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    officer = db.query(Officer).filter(Officer.username == payload.username.strip()).first()
    if not officer or not verify_password(payload.password, officer.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid officer credentials")

    token = create_access_token(officer)
    return TokenResponse(
        access_token=token,
        officer=OfficerResponse(
            id=officer.id,
            username=officer.username,
            full_name=officer.full_name,
            badge_number=officer.badge_number,
            role=officer.role,
            department=officer.department,
            is_demo=bool(officer.is_demo),
        ),
    )


@router.get("/me", response_model=OfficerResponse)
def get_me(officer: Officer = Depends(get_current_officer)):
    return OfficerResponse(
        id=officer.id,
        username=officer.username,
        full_name=officer.full_name,
        badge_number=officer.badge_number,
        role=officer.role,
        department=officer.department,
        is_demo=bool(officer.is_demo),
    )


@router.post("/logout")
def logout(officer: Officer = Depends(get_current_officer)):
    return {"message": f"Session closed for {officer.username}"}
