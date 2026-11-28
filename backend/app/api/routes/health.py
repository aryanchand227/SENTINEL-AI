"""
SENTINEL AI — Health check endpoints.

GET /api/v1/health/live   — Process liveness (always 200 if running)
GET /api/v1/health/ready  — Dependency readiness check
GET /api/v1/health/db     — Dedicated database health check with latency
"""

from __future__ import annotations

import time

from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy import text

from backend.app.core.config import get_settings
from backend.app.persistence.database import get_engine
from backend.app.siem.provider_interface import ProviderStatus
from backend.app.siem.registry import get_provider_registry

router = APIRouter()


class LivenessResponse(BaseModel):
    status: str = "ok"
    service: str = "sentinel-ai"


class ReadinessResponse(BaseModel):
    status: str  # "ready" or "degraded"
    provider: str
    data_mode: str
    checks: dict[str, str]


class DatabaseHealthResponse(BaseModel):
    status: str  # "healthy" or "unhealthy"
    database: str
    latency_ms: float
    error: str | None = None


@router.get("/live", response_model=LivenessResponse)
async def liveness() -> LivenessResponse:
    """Process liveness probe."""
    return LivenessResponse()


@router.get("/ready", response_model=ReadinessResponse)
async def readiness() -> ReadinessResponse:
    """Dependency readiness check. Reports provider and database status."""
    settings = get_settings()
    checks: dict[str, str] = {}

    # Database check — actual live ping
    try:
        engine = get_engine()
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception as e:
        checks["database"] = f"error: {str(e)[:50]}"

    # Provider check — live health verification for configured SIEM provider
    if settings.is_synthetic_mode():
        checks["provider"] = "ok"
    else:
        try:
            provider = get_provider_registry(settings).get_provider()
            prov_health = await provider.health_check()
            if prov_health.status == ProviderStatus.HEALTHY:
                checks["provider"] = "ok"
            else:
                checks["provider"] = (
                    f"{prov_health.status.value}: {(prov_health.message or '')[:80]}"
                )
        except Exception as e:
            checks["provider"] = f"error: {str(e)[:80]}"

    overall = "ready" if all(v == "ok" for v in checks.values()) else "degraded"

    return ReadinessResponse(
        status=overall,
        provider=settings.siem_provider.value,
        data_mode=settings.sentinel_data_mode.value,
        checks=checks,
    )


@router.get("/db", response_model=DatabaseHealthResponse)
async def database_health() -> DatabaseHealthResponse:
    """Explicit database health probe verifying connectivity and latency."""
    t0 = time.perf_counter()
    try:
        engine = get_engine()
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        return DatabaseHealthResponse(
            status="healthy",
            database=engine.name,
            latency_ms=latency_ms,
            error=None,
        )
    except Exception as e:
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        engine_name = "unknown"
        try:
            engine_name = get_engine().name
        except Exception:
            pass
        return DatabaseHealthResponse(
            status="unhealthy",
            database=engine_name,
            latency_ms=latency_ms,
            error=str(e),
        )

