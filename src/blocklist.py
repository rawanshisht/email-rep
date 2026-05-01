import asyncio
import json
import logging
from pathlib import Path

import httpx

logger = logging.getLogger(__name__)

BUNDLED_PATH = Path(__file__).parent / "data" / "blocklist.txt"


class BlocklistManager:
    def __init__(self, reload_interval: int, urls: list[str]):
        self._domains: frozenset[str] = frozenset()
        self._reload_interval = reload_interval
        self._urls = urls
        self._load_bundled()

    def _load_bundled(self) -> None:
        if not BUNDLED_PATH.exists():
            return
        domains: set[str] = set()
        for line in BUNDLED_PATH.read_text(encoding="utf-8").splitlines():
            line = line.strip().lower()
            if line and not line.startswith("#"):
                domains.add(line)
        self._domains = frozenset(domains)
        logger.info("Loaded %d domains from bundled list", len(self._domains))

    def contains(self, domain: str) -> bool:
        return domain.lower() in self._domains

    @property
    def size(self) -> int:
        return len(self._domains)

    async def refresh(self) -> int:
        domains: set[str] = set(self._domains)
        async with httpx.AsyncClient(timeout=30) as client:
            for url in self._urls:
                try:
                    resp = await client.get(url)
                    resp.raise_for_status()
                    if url.endswith(".json"):
                        fetched = json.loads(resp.text)
                        if isinstance(fetched, list):
                            domains.update(d.lower() for d in fetched if isinstance(d, str))
                    else:
                        for line in resp.text.splitlines():
                            line = line.strip().lower()
                            if line and not line.startswith("#"):
                                domains.add(line)
                    logger.info("Fetched blocklist from %s", url)
                except Exception as exc:
                    logger.warning("Failed to fetch %s: %s", url, exc)
        self._domains = frozenset(domains)
        logger.info("Blocklist refreshed: %d domains total", len(self._domains))
        return len(self._domains)

    async def start_reload_loop(self) -> None:
        while True:
            await asyncio.sleep(self._reload_interval)
            try:
                await self.refresh()
            except Exception as exc:
                logger.error("Blocklist reload error: %s", exc)
