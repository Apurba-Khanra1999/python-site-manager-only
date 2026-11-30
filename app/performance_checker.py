import asyncio
from datetime import datetime, timezone

import httpx
from pydantic import BaseModel

from app.config import settings
from app.security import DNSResolutionFailedError, SSRFBlockedError, validate_and_resolve_url

PAGESPEED_ENDPOINT = "https://www.googleapis.com/pagespeedonline/v5/runPagespeed"


class PerformanceCheckRequest(BaseModel):
    website_id: int | None = None
    url: str


class PerformanceCheckResult(BaseModel):
    website_id: int | None = None
    mobile_score: int | None = None
    desktop_score: int | None = None
    lcp_ms: int | None = None
    inp_ms: int | None = None
    cls: float | None = None
    load_time_ms: int | None = None
    ttfb_ms: int | None = None
    error_message: str | None = None
    checked_at: str


def _extract_score(data: dict | None) -> int | None:
    if not data:
        return None
    raw = data.get("lighthouseResult", {}).get("categories", {}).get("performance", {}).get("score")
    if raw is None:
        return None
    return int(round(float(raw) * 100))


def parse_pagespeed_results(
    mobile_data: dict | None,
    desktop_data: dict | None,
    website_id: int | None = None,
    error_message: str | None = None,
) -> PerformanceCheckResult:
    checked_at = datetime.now(timezone.utc).isoformat()
    mobile_score = _extract_score(mobile_data)
    desktop_score = _extract_score(desktop_data)

    primary = mobile_data or desktop_data or {}
    crux = primary.get("loadingExperience", {}).get("metrics", {}) or {}
    audits = primary.get("lighthouseResult", {}).get("audits", {}) or {}

    lcp_val = crux.get("LARGEST_CONTENTFUL_PAINT_MS", {}).get("percentile")
    if lcp_val is None:
        lcp_val = audits.get("largest-contentful-paint", {}).get("numericValue")

    inp_val = crux.get("INTERACTION_TO_NEXT_PAINT", {}).get("percentile")
    if inp_val is None:
        inp_val = audits.get("interaction-to-next-paint", {}).get("numericValue")
    if inp_val is None:
        inp_val = audits.get("total-blocking-time", {}).get("numericValue")

    cls_crux = crux.get("CUMULATIVE_LAYOUT_SHIFT_SCORE", {}).get("percentile")
    if cls_crux is not None:
        cls_val = round(float(cls_crux) / 100.0, 3)
    else:
        raw_cls = audits.get("cumulative-layout-shift", {}).get("numericValue")
        cls_val = round(float(raw_cls), 3) if raw_cls is not None else None

    load_val = audits.get("interactive", {}).get("numericValue")
    if load_val is None:
        load_val = audits.get("speed-index", {}).get("numericValue")

    ttfb_val = audits.get("server-response-time", {}).get("numericValue")

    return PerformanceCheckResult(
        website_id=website_id,
        mobile_score=mobile_score,
        desktop_score=desktop_score,
        lcp_ms=int(round(float(lcp_val))) if lcp_val is not None else None,
        inp_ms=int(round(float(inp_val))) if inp_val is not None else None,
        cls=cls_val,
        load_time_ms=int(round(float(load_val))) if load_val is not None else None,
        ttfb_ms=int(round(float(ttfb_val))) if ttfb_val is not None else None,
        error_message=error_message,
        checked_at=checked_at,
    )


async def _fetch_strategy(client: httpx.AsyncClient, url: str, strategy: str) -> tuple[dict | None, str | None]:
    params = {
        "url": url,
        "strategy": strategy,
        "category": "performance",
    }
    if settings.PAGESPEED_API_KEY:
        params["key"] = settings.PAGESPEED_API_KEY

    try:
        resp = await client.get(PAGESPEED_ENDPOINT, params=params)
        if resp.status_code == 200:
            return resp.json(), None
        err = resp.json().get("error", {}).get("message") if resp.headers.get("content-type", "").startswith("application/json") else resp.text
        return None, f"PageSpeed ({strategy}) HTTP {resp.status_code}: {err}"
    except Exception as exc:
        return None, f"PageSpeed ({strategy}) error: {exc}"


async def run_performance_check(req: PerformanceCheckRequest) -> PerformanceCheckResult:
    checked_at = datetime.now(timezone.utc).isoformat()
    try:
        validate_and_resolve_url(req.url)
    except (SSRFBlockedError, DNSResolutionFailedError) as exc:
        return PerformanceCheckResult(
            website_id=req.website_id,
            error_message=str(exc),
            checked_at=checked_at,
        )

    async with httpx.AsyncClient(timeout=45.0) as client:
        (mobile_data, mobile_err), (desktop_data, desktop_err) = await asyncio.gather(
            _fetch_strategy(client, req.url, "mobile"),
            _fetch_strategy(client, req.url, "desktop"),
        )

    errors = [e for e in (mobile_err, desktop_err) if e]
    return parse_pagespeed_results(
        mobile_data,
        desktop_data,
        website_id=req.website_id,
        error_message="; ".join(errors) if errors else None,
    )
