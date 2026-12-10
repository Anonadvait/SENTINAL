import re
import uuid
from datetime import date, datetime
from typing import Optional
from pydantic import BaseModel, Field, field_validator, model_validator


class LoginRequest(BaseModel):
    """User authentication login payload. Accepts email or username."""

    email: Optional[str] = Field(
        None,
        min_length=2,
        max_length=255,
        description="Registered email or username",
    )
    identifier: Optional[str] = Field(
        None,
        min_length=2,
        max_length=255,
        description="Registered Gmail or username",
    )
    password: str = Field(
        ...,
        min_length=6,
        max_length=128,
        description="Account password",
    )

    @model_validator(mode="after")
    def require_login_identifier(self) -> "LoginRequest":
        raw = (self.identifier or self.email or "").strip()
        if len(raw) < 2:
            raise ValueError("Please enter your Gmail or username.")
        return self

    def get_login_identifier(self) -> str:
        return (self.identifier or self.email or "").strip().lower()


class RegisterRequest(BaseModel):
    """New account self-registration payload."""

    full_name: str = Field(..., min_length=2, max_length=255, description="User full name")
    username: str = Field(..., min_length=3, max_length=50, description="Unique username")
    password: str = Field(..., min_length=8, max_length=128, description="Account password")
    date_of_birth: date = Field(..., description="Date of birth (YYYY-MM-DD)")
    email: str = Field(..., min_length=11, max_length=255, description="Gmail address (@gmail.com)")

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, v: str) -> str:
        cleaned = " ".join(v.strip().split())
        if len(cleaned) < 2:
            raise ValueError("Please enter your full name (at least 2 characters).")
        return cleaned

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not re.fullmatch(r"^[a-z0-9_.-]{3,50}$", cleaned):
            raise ValueError(
                "Username must be 3-50 characters and use only letters, numbers, dots, underscores, or hyphens."
            )
        return cleaned

    @field_validator("date_of_birth")
    @classmethod
    def validate_dob(cls, v: date) -> date:
        today = date.today()
        if v >= today:
            raise ValueError("Date of birth must be in the past.")
        age_years = (today - v).days / 365.25
        if age_years < 13:
            raise ValueError("You must be at least 13 years old to register.")
        if age_years > 120:
            raise ValueError("Please enter a valid date of birth.")
        return v

    @field_validator("email")
    @classmethod
    def validate_gmail(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not re.fullmatch(r"^[a-z0-9._%+-]+@gmail\.com$", cleaned):
            raise ValueError("Please enter a valid Gmail address ending in @gmail.com.")
        return cleaned


class RegisterResponse(BaseModel):
    """Returned after initial registration when Gmail verification is pending."""

    user_id: uuid.UUID
    email: str
    username: str
    full_name: str
    email_verified: bool = False
    verification_delivery: str  # 'smtp' or 'local_preview'
    expires_in_seconds: int
    message: str
    dev_verification_code: Optional[str] = None


class VerifyGmailRequest(BaseModel):
    """Submits the 6-digit verification code sent to the user's Gmail."""

    email: str = Field(..., min_length=11, max_length=255)
    code: str = Field(..., min_length=6, max_length=6)

    @field_validator("email")
    @classmethod
    def clean_email(cls, v: str) -> str:
        return v.strip().lower()

    @field_validator("code")
    @classmethod
    def clean_code(cls, v: str) -> str:
        cleaned = v.strip()
        if not re.fullmatch(r"^\d{6}$", cleaned):
            raise ValueError("Verification code must be a 6-digit number.")
        return cleaned


class VerifyGmailResponse(BaseModel):
    """Returned once Gmail verification succeeds and the account is activated."""

    verified: bool
    email: str
    username: Optional[str] = None
    message: str


class ResendVerificationRequest(BaseModel):
    """Requests a fresh 6-digit verification code for an unverified Gmail."""

    email: str = Field(..., min_length=11, max_length=255)

    @field_validator("email")
    @classmethod
    def clean_email(cls, v: str) -> str:
        return v.strip().lower()


class UserProfileResponse(BaseModel):
    """Authenticated user profile representation."""

    id: uuid.UUID
    org_id: uuid.UUID
    email: str
    username: Optional[str] = None
    full_name: str
    date_of_birth: Optional[date] = None
    role: str
    is_active: bool
    email_verified: bool = True
    email_verified_at: Optional[datetime] = None


class TokenResponse(BaseModel):
    """Signed JWT authorization response."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserProfileResponse
