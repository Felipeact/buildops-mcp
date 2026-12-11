from __future__ import annotations

import asyncio
import time
from collections import OrderedDict

from .errors import RateLimitedError


class TokenBucket:
    def __init__(self, rate_per_s: float, burst: float) -> None:
        self.rate, self.burst = rate_per_s, burst
        self.tokens, self.updated = burst, time.monotonic()

    def _refill(self) -> None:
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.updated) * self.rate)
        self.updated = now

    def try_acquire(self) -> float:
        """0 if acquired, else seconds to wait."""
        self._refill()
        if self.tokens >= 1:
            self.tokens -= 1
            return 0.0
        return (1 - self.tokens) / self.rate

    async def acquire(self) -> None:
        while (wait := self.try_acquire()) > 0:
            await asyncio.sleep(wait)


class PerUserLimiter:
    """Inbound per-user limiter (defense in depth; put a gateway in front in production)."""

    def __init__(self, per_minute: int, burst: int, max_users: int = 10_000) -> None:
        self.rate, self.burst, self.max = per_minute / 60.0, burst, max_users
        self._b: OrderedDict[str, TokenBucket] = OrderedDict()

    def check(self, user: str) -> None:
        b = self._b.get(user)
        if b is None:
            b = self._b[user] = TokenBucket(self.rate, self.burst)
            if len(self._b) > self.max:
                self._b.popitem(last=False)
        else:
            self._b.move_to_end(user)
        wait = b.try_acquire()
        if wait > 0:
            raise RateLimitedError(wait)
