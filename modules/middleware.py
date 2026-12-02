"""
Per-client rate limits, as FastAPI dependencies:

    @router.post("/api/x", dependencies=[Depends(rate_limit("analysis"))])
"""

import time
from collections import defaultdict
from threading import Lock

from fastapi import HTTPException, Request, Response

from modules.config import config
from modules.logging_config import get_logger

logger = get_logger("middleware")


class RateLimiter:
    """Sliding window: at most max_requests per window_seconds per key. Thread-safe, in memory."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets = defaultdict(list)
        self._lock = Lock()

    def _recent(self, key: str, now: float) -> list:
        self._buckets[key] = [t for t in self._buckets[key] if now - t < self.window_seconds]
        return self._buckets[key]

    def is_allowed(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            recent = self._recent(key, now)
            if len(recent) >= self.max_requests:
                return False
            recent.append(now)
            return True

    def remaining(self, key: str) -> int:
        with self._lock:
            return max(0, self.max_requests - len(self._recent(key, time.time())))


_limiters = {
    "analysis": RateLimiter(max_requests=config.security.rate_limit_per_minute, window_seconds=60),
    "read": RateLimiter(max_requests=config.security.rate_limit_per_minute * 2, window_seconds=60),
}


def rate_limit(kind: str = "read"):
    """A dependency: "analysis" for endpoints that call models, "read" for the rest."""
    limiter = _limiters[kind]

    def check(request: Request, response: Response):
        key = request.client.host if request.client else "unknown"
        token = request.headers.get("X-Session-Token")
        if token:
            key = f"{key}:{token[:8]}"
        if not limiter.is_allowed(key):
            logger.warning(f"Rate limit exceeded for {key}")
            raise HTTPException(429, "Rate limit exceeded. Please try again later.", headers={"Retry-After": "60"})
        response.headers["X-RateLimit-Remaining"] = str(limiter.remaining(key))

    return check
