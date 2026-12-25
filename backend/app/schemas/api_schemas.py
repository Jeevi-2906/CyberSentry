from typing import Optional
from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)


class OfficerResponse(BaseModel):
    id: int
    username: str
    full_name: str
    badge_number: str
    role: str
    department: str
    is_demo: bool


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    officer: OfficerResponse


class ScanWebsiteTarget(BaseModel):
    url: str = Field(..., min_length=3, max_length=512)
    website_name: Optional[str] = Field(default=None, max_length=255)
    category: str = Field(default="Fake Investment Portal", max_length=80)


class ScanRequest(BaseModel):
    targets: list[ScanWebsiteTarget] = Field(..., min_length=1, max_length=10)


class CompareRequest(BaseModel):
    website_a_id: int
    website_b_id: int


class InvestigationNotesUpdate(BaseModel):
    notes: str = Field(..., max_length=4000)


class ComplaintCreate(BaseModel):
    website_url: str = Field(..., min_length=4, max_length=512)
    reported_domain: str = Field(..., min_length=3, max_length=255)
    reported_phone: Optional[str] = Field(default=None, max_length=40)
    reported_upi: Optional[str] = Field(default=None, max_length=120)
    reported_email: Optional[str] = Field(default=None, max_length=160)
    complaint_category: str = Field(..., min_length=2, max_length=100)
    complainant_district: str = Field(..., min_length=2, max_length=100)
    amount_reported_inr: float = Field(default=0.0, ge=0.0)
    description: Optional[str] = Field(default=None, max_length=2000)
