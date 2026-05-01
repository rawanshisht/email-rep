import json
import logging
from typing import Any, Optional

import redis.asyncio as aioredis

logger = logging.getLogger(__name__)


class CacheManager:
    def __init__(self, redis_url: str, ttl: int):
        self._url = redis_url
        self._ttl = ttl
        self._client: Optional[aioredis.Redis] = None
        self._available = False

    async def connect(self) -> None:
        try:
            self._client = aioredis.from_url(self._url, decode_responses=True)
            await self._client.ping()
            self._available = True
            logger.info("Redis connected at %s", self._url)
        except Exception as exc:
            logger.warning("Redis unavailable, running without cache: %s", exc)
            self._available = False

    @property
    def is_available(self) -> bool:
        return self._available

    async def get(self, key: str) -> Optional[dict[str, Any]]:
        if not self._available or self._client is None:
            return None
        try:
            raw = await self._client.get(key)
            return json.loads(raw) if raw else None
        except Exception:
            return None

    async def set(self, key: str, value: dict[str, Any]) -> None:
        if not self._available or self._client is None:
            return
        try:
            await self._client.setex(key, self._ttl, json.dumps(value))
        except Exception:
            pass

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
