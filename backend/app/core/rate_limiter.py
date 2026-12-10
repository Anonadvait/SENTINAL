import time
import uuid
from typing import Optional, Tuple
from fastapi import HTTPException, Request, status
import redis.asyncio as aioredis

from app.config import settings
from app.core.logging import logger


class RedisRateLimiter:
    """
    Distributed Redis-backed sliding window rate limiter.
    Ensures consistent enforcement across distributed backend workers.
    Strictly fails closed with HTTP 503 if the shared rate limiter cannot be contacted.
    """

    def __init__(self):
        self._redis_client: Optional[aioredis.Redis] = None

    def get_redis(self) -> aioredis.Redis:
        if self._redis_client is None:
            self._redis_client = aioredis.from_url(
                settings.REDIS_URL,
                decode_responses=True,
                socket_timeout=1.5,
                socket_connect_timeout=1.5,
            )
        return self._redis_client

    async def check_limit(
        self,
        key_identifier: str,
        action: str,
        max_requests: int,
        window_seconds: int = 60,
    ) -> Tuple[bool, int]:
        """
        Evaluates rate limit for a given key and action via Redis.
        Returns: (allowed: bool, retry_after: int)
        Fails closed with HTTP 503 if Redis is unreachable.
        """
        redis_key = f"sentinel:ratelimit:{action}:{key_identifier}"
        now = time.time()
        clear_before = now - window_seconds

        try:
            r = self.get_redis()
            pipe = r.pipeline()
            # Clean expired timestamps outside the sliding window
            pipe.zremrangebyscore(redis_key, 0, clear_before)
            # Add current request with timestamp as score
            unique_member = f"{now}:{uuid.uuid4().hex[:8]}"
            pipe.zadd(redis_key, {unique_member: now})
            # Count events in the active window
            pipe.zcard(redis_key)
            # Set TTL on the key
            pipe.expire(redis_key, window_seconds + 5)
            # Query oldest entry for accurate Retry-After header
            pipe.zrange(redis_key, 0, 0, withscores=True)

            results = await pipe.execute()
            current_count = results[2]
            oldest_entries = results[4]

            if current_count > max_requests:
                oldest_ts = oldest_entries[0][1] if oldest_entries else clear_before
                retry_after = max(1, int(window_seconds - (now - oldest_ts)))
                return False, retry_after

            return True, 0

        except (aioredis.RedisError, ConnectionError, OSError, TimeoutError) as e:
            # FAIL-CLOSED SECURITY CONTROL:
            # Shared rate limiting cannot be verified. Do not process the protected request.
            # Reject immediately with HTTP 503 without exposing secrets in logs.
            error_type = type(e).__name__
            logger.error(
                f"Distributed rate limiter connection failure ({error_type}): unable to reach Redis service. Enforcing fail-closed policy.",
                extra={
                    "structured_data": {
                        "action": action,
                        "identifier": key_identifier,
                        "error_type": error_type,
                    }
                },
            )
            # Reset client reference to allow fresh reconnection on next request
            self._redis_client = None
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Security service temporarily unavailable: shared rate limiting could not be verified. Request rejected.",
                headers={"Retry-After": "30"},
            )

    async def close(self):
        if self._redis_client:
            await self._redis_client.aclose()
            self._redis_client = None


# Global singleton rate limiter
limiter = RedisRateLimiter()


def rate_limit(action: str, max_requests: int, window_seconds: int = 60):
    """FastAPI dependency for rate limiting."""
    async def dependency(request: Request):
        client_ip = request.client.host if request.client else "127.0.0.1"
        tenant_header = request.headers.get("X-Organization-ID", "")
        identifier = f"{client_ip}:{tenant_header}" if tenant_header else client_ip

        allowed, retry_after = await limiter.check_limit(
            key_identifier=identifier,
            action=action,
            max_requests=max_requests,
            window_seconds=window_seconds,
        )

        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Rate limit exceeded for {action}. Maximum {max_requests} requests per {window_seconds}s.",
                headers={"Retry-After": str(retry_after)},
            )

    return dependency
