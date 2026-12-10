import uuid
from typing import List, Optional
from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import decode_access_token
from app.database import get_db
from app.models.user import User

security_scheme = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
    session: AsyncSession = Depends(get_db),
) -> User:
    """
    Extracts and cryptographically validates the Bearer JWT token.
    Enforces active user existence and valid signature.
    """
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required: Missing Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials
    try:
        payload = decode_access_token(token)
        user_id_str: str = payload.get("sub")
        if not user_id_str:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token claims: missing subject identifier.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        user_id = uuid.UUID(user_id_str)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired authentication token: {str(e)}",
            headers={"WWW-Authenticate": "Bearer"},
        )

    stmt = select(User).where(User.id == user_id)
    result = await session.execute(stmt)
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account no longer exists.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive or disabled.",
        )

    return user


async def get_verified_org_id(
    user: User = Depends(get_current_user),
    x_organization_id: Optional[str] = Header(
        None,
        description="Optional tenant header. If supplied, user membership is strictly verified.",
    ),
) -> uuid.UUID:
    """
    Enforces tenant isolation by verifying the authenticated user's organization membership.
    Rejects any attempt to access another organization's scope.
    """
    if x_organization_id:
        try:
            requested_org_id = uuid.UUID(x_organization_id.strip())
        except (ValueError, TypeError):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid X-Organization-ID header: '{x_organization_id}' is not a valid UUID.",
            )

        if user.org_id != requested_org_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Tenant authorization violation: You do not have access to organization '{requested_org_id}'.",
            )
        return requested_org_id

    # Default to the authenticated user's assigned organization
    return user.org_id


def require_role(allowed_roles: List[str]):
    """Role-based access control dependency factory."""
    async def role_checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions: role '{user.role}' is not authorized for this operation.",
            )
        return user

    return role_checker


def get_client_ip(request: Request) -> Optional[str]:
    """Extracts client IP address safely from direct connection."""
    return request.client.host if request.client else None
