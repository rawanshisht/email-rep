import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Security, status
from fastapi.security.api_key import APIKeyHeader
from pydantic import BaseModel

from .blocklist import BlocklistManager
from .cache import CacheManager
from .classifier import classify_domain
from .config import settings

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# --- Singletons (created at import time, connected in lifespan) ---
_blocklist = BlocklistManager(
    reload_interval=settings.blocklist_reload_interval_seconds,
    urls=settings.blocklist_urls,
)
_cache = CacheManager(redis_url=settings.redis_url, ttl=settings.cache_ttl_seconds)

# --- Auth ---
_api_key_header = APIKeyHeader(name="X-Api-Key", auto_error=True)


async def _require_api_key(key: str = Security(_api_key_header)) -> str:
    if key != settings.api_key:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={"error": "Invalid API key", "code": "FORBIDDEN"})
    return key


# --- Lifespan ---
@asynccontextmanager
async def lifespan(app: FastAPI):
    await _cache.connect()
    await _blocklist.refresh()
    reload_task = asyncio.create_task(_blocklist.start_reload_loop())
    try:
        yield
    finally:
        reload_task.cancel()
        await _cache.close()


# --- App ---
app = FastAPI(
    title="Disposable Email Classification API",
    version="1.0.0",
    description=(
        "Classifies an email address as disposable or legitimate. "
        "Uses a blocklist (refreshed every 5 min) and MX fingerprinting."
    ),
    lifespan=lifespan,
)


# --- Schemas ---
class ClassifyRequest(BaseModel):
    email: str


class ClassifyResponse(BaseModel):
    email: str
    domain: str
    disposable: bool
    score: float
    reason: str
    degraded: bool = False


class HealthResponse(BaseModel):
    status: str
    blocklist_size: int
    cache_available: bool


class ErrorResponse(BaseModel):
    error: str
    code: str


# --- Routes ---
@app.post(
    "/v1/classify",
    response_model=ClassifyResponse,
    summary="Classify an email address",
    responses={
        400: {"model": ErrorResponse, "description": "Malformed email"},
        403: {"model": ErrorResponse, "description": "Invalid or missing API key"},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
    },
)
async def classify(
    req: ClassifyRequest,
    _: str = Depends(_require_api_key),
) -> ClassifyResponse:
    email = req.email.strip().lower()

    if "@" not in email:
        raise HTTPException(
            status_code=400,
            detail={"error": "Missing @ in email address", "code": "INVALID_EMAIL"},
        )
    local, domain = email.split("@", 1)
    if not local or not domain or "." not in domain:
        raise HTTPException(
            status_code=400,
            detail={"error": "Invalid email format", "code": "INVALID_EMAIL"},
        )

    cache_key = f"classify:{domain}"
    cached: dict[str, Any] | None = await _cache.get(cache_key)
    if cached:
        return ClassifyResponse(email=email, **cached)

    result = await classify_domain(domain, _blocklist)

    payload: dict[str, Any] = {
        "domain": domain,
        "disposable": result.disposable,
        "score": result.score,
        "reason": result.reason,
        "degraded": result.degraded,
    }

    if not result.degraded:
        await _cache.set(cache_key, payload)

    return ClassifyResponse(email=email, **payload)


@app.get("/health", response_model=HealthResponse, summary="Service health check")
async def health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        blocklist_size=_blocklist.size,
        cache_available=_cache.is_available,
    )
