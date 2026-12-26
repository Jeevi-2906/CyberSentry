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
    role_code: str
    department: str
    permissions: list[str]
    is_demo: bool


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    officer: OfficerResponse


class ScanWebsiteTarget(BaseModel):
    url: str = Field(..., min_length=3, max_length=512)
    website_name: Optional[str] = Field(default=None, max_length=255)
    category: str = Field(default="Suspicious – category undetermined", max_length=100)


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


class OfficerVerificationRequest(BaseModel):
    decision: str = Field(..., pattern="^(Accepted|Rejected|Modified|Requires Further Examination|Benign/False Positive)$")
    final_category: str = Field(..., min_length=2, max_length=100)
    remarks: str = Field(default="", max_length=2000)
    red_flag_decisions: dict[str, str] = Field(default_factory=dict)
    evidence_refs: list[str] = Field(default_factory=list)


class DraftNoticeRequest(BaseModel):
    investigation_id: int
    recipient_placeholder: str = Field(default="[INTERMEDIARY / NODAL OFFICER PLACEHOLDER]", max_length=255)
    officer_remarks: str = Field(default="", max_length=2000)


class MonitoringCreateRequest(BaseModel):
    website_id: int
    frequency_minutes: int = Field(default=60, ge=5, le=10080)
    checks_config: dict[str, bool] = Field(
        default_factory=lambda: {
            "dns_changes": True,
            "ip_changes": True,
            "ssl_changes": True,
            "availability": True,
            "content_changes": True,
            "payment_changes": True,
            "redirect_changes": True,
            "blacklist_changes": True,
            "domain_info_changes": True,
        }
    )


class BlacklistCreateRequest(BaseModel):
    indicator_type: str = Field(..., min_length=2, max_length=40)
    indicator_value: str = Field(..., min_length=2, max_length=255)
    status: str = Field(default="Reported", pattern="^(Confirmed Blacklisted|Reported|Suspected)$")
    source_name: str = Field(default="CyberSentry Officer Entry (Demo)", max_length=120)
    reason: str = Field(..., min_length=3, max_length=1000)
