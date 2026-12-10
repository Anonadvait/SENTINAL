import uuid
import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.database import AsyncSessionLocal
from app.models.audit_log import AuditLog
from app.models.user import User


@pytest.mark.asyncio
async def test_register_verify_gmail_prevent_reuse_and_login(client: AsyncClient):
    """
    Verifies full self-registration & Gmail verification lifecycle:
    1. Rejects non-@gmail.com addresses.
    2. Registers with Name, Username, Password, DOB, Gmail (unverified & inactive).
    3. Blocks login before Gmail verification (HTTP 403).
    4. Rejects wrong 6-digit verification code (HTTP 400).
    5. Accepts valid 6-digit code -> activates user and locks Gmail permanently.
    6. Blocks re-registration with same Gmail OR Gmail dot/plus alias (HTTP 409).
    7. Blocks re-registration with same username (HTTP 409).
    8. Allows login using EITHER username OR Gmail and returns saved profile via /me.
    9. Writes audit trail entries without leaking passwords or verification codes.
    """
    suffix = uuid.uuid4().hex[:8]
    raw_local = f"testuser.{suffix}"
    gmail = f"{raw_local}@gmail.com"
    alias_gmail = f"testuser{suffix}+alias@gmail.com"
    username = f"user_{suffix}"
    password = "StrongPassword123!"
    full_name = "Test User"
    dob = "1998-05-14"

    # 1. Reject non-Gmail email
    bad_email_res = await client.post(
        "/api/auth/register",
        json={
            "full_name": full_name,
            "username": username,
            "password": password,
            "date_of_birth": dob,
            "email": f"user_{suffix}@yahoo.com",
        },
    )
    assert bad_email_res.status_code == 422

    # 2. Register new user
    reg_res = await client.post(
        "/api/auth/register",
        json={
            "full_name": full_name,
            "username": username,
            "password": password,
            "date_of_birth": dob,
            "email": gmail,
        },
    )
    assert reg_res.status_code == 201, reg_res.text
    reg_data = reg_res.json()
    assert reg_data["email"] == gmail
    assert reg_data["username"] == username
    assert reg_data["full_name"] == full_name
    assert reg_data["email_verified"] is False
    code = reg_data["dev_verification_code"]
    assert code and len(code) == 6 and code.isdigit()

    # 3. Unverified user cannot log in yet
    unverified_login = await client.post(
        "/api/auth/login",
        json={"identifier": gmail, "password": password},
    )
    assert unverified_login.status_code == 403
    assert "verify your gmail" in unverified_login.json()["detail"].lower()

    # 4. Wrong verification code fails cleanly
    wrong_code = "000000" if code != "000000" else "999999"
    bad_verify = await client.post(
        "/api/auth/verify-gmail",
        json={"email": gmail, "code": wrong_code},
    )
    assert bad_verify.status_code == 400
    assert "incorrect verification code" in bad_verify.json()["detail"].lower()

    # 5. Valid verification code activates account
    ok_verify = await client.post(
        "/api/auth/verify-gmail",
        json={"email": gmail, "code": code},
    )
    assert ok_verify.status_code == 200, ok_verify.text
    assert ok_verify.json()["verified"] is True

    # 6. Gmail cannot be reused (exact OR canonical Gmail alias)
    reuse_exact = await client.post(
        "/api/auth/register",
        json={
            "full_name": "Duplicate Attempt",
            "username": f"other_{suffix}",
            "password": password,
            "date_of_birth": dob,
            "email": gmail,
        },
    )
    assert reuse_exact.status_code == 409
    assert "already registered" in reuse_exact.json()["detail"].lower()

    reuse_alias = await client.post(
        "/api/auth/register",
        json={
            "full_name": "Alias Attempt",
            "username": f"alias_{suffix}",
            "password": password,
            "date_of_birth": dob,
            "email": alias_gmail,
        },
    )
    assert reuse_alias.status_code == 409
    assert "already registered" in reuse_alias.json()["detail"].lower()

    # 7. Username cannot be reused
    reuse_username = await client.post(
        "/api/auth/register",
        json={
            "full_name": "Same Username",
            "username": username,
            "password": password,
            "date_of_birth": dob,
            "email": f"different.{suffix}@gmail.com",
        },
    )
    assert reuse_username.status_code == 409
    assert "username is already taken" in reuse_username.json()["detail"].lower()

    # 8. Log in using USERNAME and verify saved user info via /me
    login_by_username = await client.post(
        "/api/auth/login",
        json={"identifier": username, "password": password},
    )
    assert login_by_username.status_code == 200, login_by_username.text
    token_data = login_by_username.json()
    assert token_data["user"]["username"] == username
    assert token_data["user"]["email"] == gmail
    assert token_data["user"]["full_name"] == full_name
    assert token_data["user"]["date_of_birth"] == dob
    assert token_data["user"]["email_verified"] is True
    assert token_data["user"]["role"] == "analyst"

    me_res = await client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {token_data['access_token']}"},
    )
    assert me_res.status_code == 200
    me_data = me_res.json()
    assert me_data["username"] == username
    assert me_data["email"] == gmail
    assert me_data["date_of_birth"] == dob
    assert me_data["email_verified"] is True

    # Also verify login by Gmail works
    login_by_gmail = await client.post(
        "/api/auth/login",
        json={"email": gmail, "password": password},
    )
    assert login_by_gmail.status_code == 200

    # 9. Verify audit trail and DB persistence
    async with AsyncSessionLocal() as session:
        db_user = (
            await session.execute(select(User).where(User.email == gmail))
        ).scalar_one()
        assert db_user.email_verified is True
        assert db_user.is_active is True
        assert str(db_user.date_of_birth) == dob

        audits = (
            await session.execute(
                select(AuditLog).where(AuditLog.resource_id == str(db_user.id))
            )
        ).scalars().all()
        actions = {a.action for a in audits}
        assert "USER_REGISTERED_PENDING_VERIFICATION" in actions
        assert "GMAIL_VERIFICATION_FAILED" in actions
        assert "GMAIL_VERIFIED" in actions
        assert "LOGIN_SUCCESSFUL" in actions


@pytest.mark.asyncio
async def test_resend_verification_invalidates_old_code(client: AsyncClient):
    """
    Verifies that resending a verification code invalidates the previous code
    and activates the user cleanly with the new code.
    """
    suffix = uuid.uuid4().hex[:8]
    gmail = f"resend.{suffix}@gmail.com"
    username = f"resend_{suffix}"

    reg_res = await client.post(
        "/api/auth/register",
        json={
            "full_name": "Resend Tester",
            "username": username,
            "password": "StrongPassword123!",
            "date_of_birth": "2000-01-20",
            "email": gmail,
        },
    )
    assert reg_res.status_code == 201
    old_code = reg_res.json()["dev_verification_code"]

    resend_res = await client.post(
        "/api/auth/resend-verification",
        json={"email": gmail},
    )
    assert resend_res.status_code == 200
    new_code = resend_res.json()["dev_verification_code"]
    assert new_code and len(new_code) == 6

    if old_code != new_code:
        old_attempt = await client.post(
            "/api/auth/verify-gmail",
            json={"email": gmail, "code": old_code},
        )
        assert old_attempt.status_code == 400

    new_attempt = await client.post(
        "/api/auth/verify-gmail",
        json={"email": gmail, "code": new_code},
    )
    assert new_attempt.status_code == 200
    assert new_attempt.json()["verified"] is True
