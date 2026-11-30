import hmac
from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel

from app.checker import (
    MonitoringCheckRequest,
    MonitoringCheckResult,
    perform_batch_checks,
    perform_check,
)
from app.config import settings
from app.domain_checker import (
    DomainLookupRequest,
    DomainLookupResult,
    lookup_domain_expiry,
)
from app.ssl_checker import (
    SslCheckRequest,
    SslCheckResult,
    check_ssl_certificate,
)
from app.performance_checker import (
    PerformanceCheckRequest,
    PerformanceCheckResult,
    run_performance_check,
)
from app.broken_link_checker import (
    BrokenLinkScanRequest,
    BrokenLinkScanResult,
    scan_broken_links,
)

app = FastAPI(
    title=settings.APP_NAME,
    version="1.0.0",
    docs_url="/docs" if settings.APP_ENV == "local" else None,
    redoc_url=None,
)


def verify_secret(x_monitoring_secret: str = Header(default="")) -> None:
    if not settings.MONITORING_ENGINE_SECRET or not hmac.compare_digest(
        settings.MONITORING_ENGINE_SECRET, x_monitoring_secret
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid monitoring engine secret.",
        )


class BatchCheckRequest(BaseModel):
    checks: list[MonitoringCheckRequest]


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "service": settings.APP_NAME,
        "max_concurrent_checks": settings.MAX_CONCURRENT_CHECKS,
    }


@app.post("/api/v1/check", response_model=MonitoringCheckResult, dependencies=[Depends(verify_secret)])
async def check_single(payload: MonitoringCheckRequest):
    return await perform_check(payload)


@app.post("/api/v1/check/batch", response_model=list[MonitoringCheckResult], dependencies=[Depends(verify_secret)])
async def check_batch(payload: BatchCheckRequest):
    return await perform_batch_checks(payload.checks)


@app.post("/api/v1/domain/lookup", response_model=DomainLookupResult, dependencies=[Depends(verify_secret)])
async def domain_lookup(payload: DomainLookupRequest):
    return await lookup_domain_expiry(payload)


@app.post("/api/v1/ssl/check", response_model=SslCheckResult, dependencies=[Depends(verify_secret)])
async def ssl_check(payload: SslCheckRequest):
    return await check_ssl_certificate(payload)


@app.post("/api/v1/performance/check", response_model=PerformanceCheckResult, dependencies=[Depends(verify_secret)])
async def performance_check(payload: PerformanceCheckRequest):
    return await run_performance_check(payload)


@app.post("/api/v1/broken-links/scan", response_model=BrokenLinkScanResult, dependencies=[Depends(verify_secret)])
async def broken_links_scan(payload: BrokenLinkScanRequest):
    return await scan_broken_links(payload)
