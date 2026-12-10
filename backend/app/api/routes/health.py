from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession
import redis.asyncio as aioredis

from app.config import settings
from app.core.logging import logger
from app.database import get_db
from app.schemas.overview import HealthResponse

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse)
async def check_health(session: AsyncSession = Depends(get_db)) -> HealthResponse:
    """
    Health check endpoint verifying application, database, and Redis connectivity.
    Sanitizes all internal diagnostic messages to prevent information disclosure.
    """
    db_status = "unhealthy"
    try:
        res = await session.execute(text("SELECT 1"))
        if res.scalar() == 1:
            db_status = "healthy"
    except Exception as e:
        logger.error(f"Health check database probe failed: {str(e)}")
        db_status = "unhealthy"

    redis_status = "unhealthy"
    try:
        r = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        pong = await r.ping()
        await r.aclose()
        if pong:
            redis_status = "healthy"
    except Exception as e:
        logger.error(f"Health check Redis probe failed: {str(e)}")
        redis_status = "unreachable"

    overall = "healthy" if db_status == "healthy" else "degraded"

    return HealthResponse(
        status=overall,
        version=settings.APP_VERSION,
        database=db_status,
        redis=redis_status,
        timestamp=datetime.now(timezone.utc),
    )
