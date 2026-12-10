import uuid
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_client_ip, get_current_user
from app.config import settings
from app.core.logging import logger
from app.core.rate_limiter import limiter
from app.core.security import create_access_token, hash_password, verify_password
from app.database import get_db
from app.models.audit_log import AuditLog
from app.models.email_verification import EmailVerification
from app.models.user import User
from app.schemas.auth import (
    LoginRequest,
    RegisterRequest,
    RegisterResponse,
    ResendVerificationRequest,
    TokenResponse,
    UserProfileResponse,
    VerifyGmailRequest,
    VerifyGmailResponse,
)
from app.services.email_verification import (
    canonicalize_gmail,
    generate_verification_code,
    hash_verification_code,
    is_valid_gmail,
    send_gmail_verification_code,
    verify_code_hash,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _to_user_profile(user: User) -> UserProfileResponse:
    return UserProfileResponse(
        id=user.id,
        org_id=user.org_id,
        email=user.email,
        username=user.username,
        full_name=user.full_name,
        date_of_birth=user.date_of_birth,
        role=user.role,
        is_active=user.is_active,
        email_verified=user.email_verified,
        email_verified_at=user.email_verified_at,
    )


async def _issue_verification_code(
    session: AsyncSession,
    user: User,
) -> tuple[str, str, int]:
    """
    Invalidates any prior unverified codes for the user, generates a new 6-digit
    code, persists its keyed HMAC hash, and delivers it (SMTP or local preview).
    """
    now = datetime.now(timezone.utc)
    expires_delta = timedelta(minutes=settings.VERIFICATION_CODE_EXPIRE_MINUTES)
    expires_at = now + expires_delta

    # Invalidate older active codes for this user
    await session.execute(
        update(EmailVerification)
        .where(
            EmailVerification.user_id == user.id,
            EmailVerification.verified_at.is_(None),
            EmailVerification.invalidated_at.is_(None),
        )
        .values(invalidated_at=now)
    )

    code = generate_verification_code()
    code_hash = hash_verification_code(user.id, code)

    verif = EmailVerification(
        id=uuid.uuid4(),
        user_id=user.id,
        org_id=user.org_id,
        email=user.email,
        code_hash=code_hash,
        attempts=0,
        max_attempts=5,
        expires_at=expires_at,
    )
    session.add(verif)
    await session.flush()

    try:
        sent_via_smtp, delivery_mode = await send_gmail_verification_code(
            to_email=user.email,
            full_name=user.full_name,
            code=code,
        )
    except Exception as exc:
        logger.error(f"SMTP verification delivery failed ({type(exc).__name__})")
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Could not send the verification email. Please check the server's Gmail SMTP username and App Password.",
        )
    _ = sent_via_smtp
    return code, delivery_mode, int(expires_delta.total_seconds())


@router.post(
    "/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
    description=(
        "Registers a user with Name, Username, Password, Date of Birth, and Gmail. "
        "Creates an unverified account and sends a 6-digit Gmail verification code. "
        "Verified Gmail addresses cannot be reused."
    ),
)
async def register(
    request: Request,
    payload: RegisterRequest,
    session: AsyncSession = Depends(get_db),
) -> RegisterResponse:
    client_ip = get_client_ip(request) or "unknown"

    allowed, retry_after = await limiter.check_limit(
        key_identifier=client_ip,
        action="register",
        max_requests=settings.RATE_LIMIT_LOGIN_PER_MINUTE,
        window_seconds=60,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many registration attempts. Please try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    email_clean = payload.email.strip().lower()
    if not is_valid_gmail(email_clean):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Please enter a valid Gmail address ending in @gmail.com.",
        )

    canonical_gmail = canonicalize_gmail(email_clean)
    username_clean = payload.username.strip().lower()
    default_org_uuid = uuid.UUID(settings.DEFAULT_ORG_ID)

    # 1. Check if this Gmail (exact or canonical alias) is already registered
    existing_email_stmt = select(User).where(
        or_(
            func.lower(User.email) == email_clean,
            User.canonical_email == canonical_gmail,
        )
    )
    existing_email_user = (await session.execute(existing_email_stmt)).scalar_one_or_none()

    if existing_email_user and existing_email_user.email_verified:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This Gmail address is already registered and verified. You cannot use this Gmail again.",
        )

    # 2. Check username uniqueness
    existing_username_stmt = select(User).where(func.lower(User.username) == username_clean)
    existing_username_user = (await session.execute(existing_username_stmt)).scalar_one_or_none()

    if existing_username_user and (
        not existing_email_user or existing_username_user.id != existing_email_user.id
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This username is already taken. Please choose a different username.",
        )

    # 3. Create new pending user or refresh an unverified pending user
    if existing_email_user and not existing_email_user.email_verified:
        user = existing_email_user
        user.email = email_clean
        user.canonical_email = canonical_gmail
        user.username = username_clean
        user.full_name = payload.full_name
        user.date_of_birth = payload.date_of_birth
        user.hashed_password = hash_password(payload.password)
        user.is_active = False
        user.email_verified = False
    else:
        user = User(
            id=uuid.uuid4(),
            org_id=default_org_uuid,
            email=email_clean,
            canonical_email=canonical_gmail,
            username=username_clean,
            date_of_birth=payload.date_of_birth,
            hashed_password=hash_password(payload.password),
            full_name=payload.full_name,
            role="analyst",
            is_active=False,
            email_verified=False,
        )
        session.add(user)
        await session.flush()

    # 4. Issue Gmail verification code
    code, delivery_mode, expires_seconds = await _issue_verification_code(session, user)

    # 5. Audit registration attempt (never log password or raw verification code)
    audit = AuditLog(
        id=uuid.uuid4(),
        org_id=user.org_id,
        user_id=user.id,
        action="USER_REGISTERED_PENDING_VERIFICATION",
        resource_type="USER",
        resource_id=str(user.id),
        ip_address=client_ip,
        payload={
            "email": user.email,
            "username": user.username,
            "delivery_mode": delivery_mode,
        },
    )
    session.add(audit)
    await session.commit()

    message = (
        f"A 6-digit verification code has been sent to {user.email}."
        if delivery_mode == "smtp"
        else f"Account saved. Enter the 6-digit verification code below to verify {user.email}."
    )

    return RegisterResponse(
        user_id=user.id,
        email=user.email,
        username=user.username or username_clean,
        full_name=user.full_name,
        email_verified=False,
        verification_delivery=delivery_mode,
        expires_in_seconds=expires_seconds,
        message=message,
        dev_verification_code=code if delivery_mode == "local_preview" else None,
    )


@router.post(
    "/verify-gmail",
    response_model=VerifyGmailResponse,
    summary="Verify Gmail registration code",
    description="Validates the 6-digit verification code, activates the user account, and permanently locks the Gmail against reuse.",
)
async def verify_gmail(
    request: Request,
    payload: VerifyGmailRequest,
    session: AsyncSession = Depends(get_db),
) -> VerifyGmailResponse:
    client_ip = get_client_ip(request) or "unknown"

    allowed, retry_after = await limiter.check_limit(
        key_identifier=client_ip,
        action="verify_gmail",
        max_requests=settings.RATE_LIMIT_LOGIN_PER_MINUTE,
        window_seconds=60,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many verification attempts. Please retry after {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    email_clean = payload.email.strip().lower()
    user_stmt = select(User).where(func.lower(User.email) == email_clean)
    user = (await session.execute(user_stmt)).scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No registration found for this Gmail address.",
        )

    if user.email_verified:
        return VerifyGmailResponse(
            verified=True,
            email=user.email,
            username=user.username,
            message="This Gmail address is already verified. You can sign in now.",
        )

    verif_stmt = (
        select(EmailVerification)
        .where(
            EmailVerification.user_id == user.id,
            EmailVerification.verified_at.is_(None),
            EmailVerification.invalidated_at.is_(None),
        )
        .order_by(EmailVerification.created_at.desc())
        .limit(1)
    )
    verif = (await session.execute(verif_stmt)).scalar_one_or_none()

    if not verif:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No active verification code found. Please request a new code.",
        )

    now = datetime.now(timezone.utc)
    if verif.expires_at < now:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification code has expired. Please request a new code.",
        )

    if verif.attempts >= verif.max_attempts:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many wrong codes entered. Please request a new verification code.",
        )

    if not verify_code_hash(user.id, payload.code, verif.code_hash):
        verif.attempts += 1
        session.add(
            AuditLog(
                id=uuid.uuid4(),
                org_id=user.org_id,
                user_id=user.id,
                action="GMAIL_VERIFICATION_FAILED",
                resource_type="USER",
                resource_id=str(user.id),
                ip_address=client_ip,
                payload={"email": user.email, "attempts": verif.attempts},
            )
        )
        await session.commit()
        remaining = max(0, verif.max_attempts - verif.attempts)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Incorrect verification code. {remaining} attempt(s) remaining.",
        )

    # Mark code & user verified and activate account
    verif.verified_at = now
    user.email_verified = True
    user.email_verified_at = now
    user.is_active = True

    session.add(
        AuditLog(
            id=uuid.uuid4(),
            org_id=user.org_id,
            user_id=user.id,
            action="GMAIL_VERIFIED",
            resource_type="USER",
            resource_id=str(user.id),
            ip_address=client_ip,
            payload={"email": user.email, "username": user.username},
        )
    )
    await session.commit()

    return VerifyGmailResponse(
        verified=True,
        email=user.email,
        username=user.username,
        message="Gmail verified successfully! Your account is ready and this Gmail is now locked to your account.",
    )


@router.post(
    "/resend-verification",
    response_model=RegisterResponse,
    summary="Resend Gmail verification code",
    description="Generates and sends a fresh 6-digit verification code for an unverified registration.",
)
async def resend_verification(
    request: Request,
    payload: ResendVerificationRequest,
    session: AsyncSession = Depends(get_db),
) -> RegisterResponse:
    client_ip = get_client_ip(request) or "unknown"

    allowed, retry_after = await limiter.check_limit(
        key_identifier=client_ip,
        action="resend_verification",
        max_requests=settings.RATE_LIMIT_LOGIN_PER_MINUTE,
        window_seconds=60,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many requests. Please wait {retry_after} seconds before requesting another code.",
            headers={"Retry-After": str(retry_after)},
        )

    email_clean = payload.email.strip().lower()
    user_stmt = select(User).where(func.lower(User.email) == email_clean)
    user = (await session.execute(user_stmt)).scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No registration found for this Gmail address.",
        )

    if user.email_verified:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This Gmail address is already verified. Please sign in.",
        )

    code, delivery_mode, expires_seconds = await _issue_verification_code(session, user)

    session.add(
        AuditLog(
            id=uuid.uuid4(),
            org_id=user.org_id,
            user_id=user.id,
            action="GMAIL_VERIFICATION_RESENT",
            resource_type="USER",
            resource_id=str(user.id),
            ip_address=client_ip,
            payload={"email": user.email, "delivery_mode": delivery_mode},
        )
    )
    await session.commit()

    message = (
        f"A new 6-digit verification code has been sent to {user.email}."
        if delivery_mode == "smtp"
        else f"New verification code generated for {user.email}."
    )

    return RegisterResponse(
        user_id=user.id,
        email=user.email,
        username=user.username or "",
        full_name=user.full_name,
        email_verified=False,
        verification_delivery=delivery_mode,
        expires_in_seconds=expires_seconds,
        message=message,
        dev_verification_code=code if delivery_mode == "local_preview" else None,
    )


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Analyst Login",
    description="Authenticates credentials (email/Gmail or username) and returns a cryptographically signed JWT bearer token.",
)
async def login(
    request: Request,
    credentials: LoginRequest,
    session: AsyncSession = Depends(get_db),
) -> TokenResponse:
    client_ip = get_client_ip(request) or "unknown"

    # Enforce distributed Redis-backed rate limiting (fail closed)
    allowed, retry_after = await limiter.check_limit(
        key_identifier=client_ip,
        action="login",
        max_requests=settings.RATE_LIMIT_LOGIN_PER_MINUTE,
        window_seconds=60,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many authentication attempts. Please retry after {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    login_key = credentials.get_login_identifier()
    stmt = select(User).where(
        or_(
            func.lower(User.email) == login_key,
            func.lower(User.username) == login_key,
        )
    )
    result = await session.execute(stmt)
    user = result.scalar_one_or_none()

    if not user or not verify_password(credentials.password, user.hashed_password):
        # Audit failed login attempt (do not log plain password!)
        if user:
            audit_fail = AuditLog(
                id=uuid.uuid4(),
                org_id=user.org_id,
                user_id=user.id,
                action="LOGIN_FAILED",
                resource_type="USER",
                resource_id=str(user.id),
                ip_address=client_ip,
                payload={"identifier": login_key, "reason": "Bad credentials"},
            )
            session.add(audit_fail)
            await session.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.email_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Please verify your Gmail address before signing in.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is disabled. Contact your SOC administrator.",
        )

    # Generate JWT token
    access_token = create_access_token(
        subject=str(user.id),
        org_id=str(user.org_id),
        role=user.role,
    )

    # Audit successful login
    audit_success = AuditLog(
        id=uuid.uuid4(),
        org_id=user.org_id,
        user_id=user.id,
        action="LOGIN_SUCCESSFUL",
        resource_type="USER",
        resource_id=str(user.id),
        ip_address=client_ip,
        payload={"email": user.email, "username": user.username, "role": user.role},
    )
    session.add(audit_success)
    await session.commit()

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=_to_user_profile(user),
    )


@router.get(
    "/me",
    response_model=UserProfileResponse,
    summary="Get Current User Profile",
    description="Returns authenticated profile context for the active session.",
)
async def get_me(user: User = Depends(get_current_user)) -> UserProfileResponse:
    return _to_user_profile(user)
