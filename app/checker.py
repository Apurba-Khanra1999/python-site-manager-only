import asyncio
import errno
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import httpx
from pydantic import BaseModel, Field

from app.config import settings
from app.security import DNSResolutionFailedError, SSRFBlockedError, validate_and_resolve_url


class MonitoringCheckRequest(BaseModel):
    website_id: int
    url: str
    method: str = Field(default="GET", pattern="^(GET|HEAD|get|head)$")
    timeout: int = Field(default=15, ge=1, le=60)
    expected_status_codes: list[int] = Field(default_factory=list)
    required_keyword: str | None = None
    forbidden_keyword: str | None = None
    check_path: str | None = None
    expected_redirect_url: str | None = None
    content_check_case_sensitive: bool = False


class MonitoringCheckResult(BaseModel):
    website_id: int
    http_status_code: int | None = None
    response_time_ms: int | None = None
    is_up: bool
    error_message: str | None = None
    failure_category: str | None = None
    request_method: str
    final_url: str | None = None
    redirect_count: int = 0
    content_check_passed: bool | None = None
    content_check_details: str | None = None
    checked_at: str


def _is_expected_status(status_code: int, expected_codes: list[int]) -> bool:
    if not expected_codes:
        return 200 <= status_code <= 299
    return status_code in expected_codes


def _build_target_url(base_url: str, check_path: str | None) -> str:
    if not check_path or not check_path.strip():
        return base_url
    cleaned = check_path.strip()
    if cleaned.startswith(("http://", "https://")):
        return base_url
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return urljoin(origin + "/", cleaned.lstrip("/"))


def _normalize_url_for_compare(url: str) -> str:
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path.rstrip("/") or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{scheme}://{netloc}{path}{query}"


def _evaluate_content_and_redirect(
    req: MonitoringCheckRequest,
    response: httpx.Response,
    final_url: str,
    redirect_count: int,
) -> tuple[bool, str | None, str | None, str | None]:
    """
    Evaluate redirect, required keyword, and forbidden keyword assertions.
    Returns (has_checks, passed, failure_category, detail_message).
    """
    has_redirect_check = bool(req.expected_redirect_url and req.expected_redirect_url.strip())
    has_required = bool(req.required_keyword and req.required_keyword.strip())
    has_forbidden = bool(req.forbidden_keyword and req.forbidden_keyword.strip())

    if not (has_redirect_check or has_required or has_forbidden):
        return False, None, None, None

    if has_redirect_check:
        expected_norm = _normalize_url_for_compare(req.expected_redirect_url)
        actual_norm = _normalize_url_for_compare(final_url)
        if redirect_count == 0 or actual_norm != expected_norm:
            msg = f"Redirect check failed: expected redirect to {req.expected_redirect_url.strip()}, got {final_url} ({redirect_count} redirects)"
            return True, False, "Redirect Mismatch", msg

    if has_required or has_forbidden:
        body = response.text or ""
        haystack = body if req.content_check_case_sensitive else body.lower()

        if has_required:
            needle = req.required_keyword.strip()
            needle_cmp = needle if req.content_check_case_sensitive else needle.lower()
            if not body.strip():
                msg = f"Blank page detected; required keyword '{needle}' is missing"
                return True, False, "Content Check Failed", msg
            if needle_cmp not in haystack:
                msg = f"Required keyword missing from page content: '{needle}'"
                return True, False, "Content Check Failed", msg

        if has_forbidden:
            forbidden = req.forbidden_keyword.strip()
            forbidden_cmp = forbidden if req.content_check_case_sensitive else forbidden.lower()
            if forbidden_cmp in haystack:
                msg = f"Forbidden keyword detected in page content: '{forbidden}'"
                return True, False, "Content Check Failed", msg

    return True, True, None, "All content and availability checks passed"


def _classify_exception(exc: Exception) -> tuple[str, str]:
    if isinstance(exc, SSRFBlockedError):
        return "SSL/Transport Error" if "SSL" in str(exc) else "Connection Error", str(exc)
    if isinstance(exc, DNSResolutionFailedError):
        return "DNS Resolution Error", str(exc)
    if isinstance(exc, httpx.TimeoutException):
        return "Connection Timeout", f"Request timed out: {exc}"
    if isinstance(exc, httpx.ConnectError):
        msg = str(exc)
        cause = exc.__cause__
        if isinstance(cause, ConnectionRefusedError) or "10061" in msg or "Connection refused" in msg or f"Errno {errno.ECONNREFUSED}" in msg:
            return "Connection Refused", f"Connection refused by target host: {msg}"
        if isinstance(cause, ssl.SSLError) or "SSL" in msg or "TLS" in msg or "certificate" in msg.lower():
            return "SSL/Transport Error", f"SSL/TLS handshake error: {msg}"
        if "NameResolutionError" in msg or "getaddrinfo" in msg or "Name or service not known" in msg:
            return "DNS Resolution Error", f"DNS resolution failed: {msg}"
        return "Connection Error", f"Connection failed: {msg}"
    if isinstance(exc, (httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError)):
        return "SSL/Transport Error", f"Transport error: {exc}"
    return "Unknown Error", f"Unexpected error: {exc}"


async def perform_check(req: MonitoringCheckRequest) -> MonitoringCheckResult:
    needs_body = bool((req.required_keyword and req.required_keyword.strip()) or (req.forbidden_keyword and req.forbidden_keyword.strip()))
    method = "GET" if needs_body else req.method.upper()
    current_url = _build_target_url(req.url, req.check_path)
    redirect_count = 0
    started = time.perf_counter()
    checked_at = datetime.now(timezone.utc).isoformat()

    try:
        timeout = httpx.Timeout(req.timeout, connect=min(req.timeout, 10))
        headers = {"User-Agent": settings.USER_AGENT}

        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            verify=True,
            headers=headers,
        ) as client:
            response: httpx.Response | None = None

            while True:
                # Revalidate SSRF rules and DNS before every hop (initial + redirects)
                validate_and_resolve_url(current_url)
                response = await client.request(method, current_url)

                if response.is_redirect and redirect_count < settings.MAX_REDIRECTS:
                    location = response.headers.get("location")
                    if not location:
                        break
                    current_url = urljoin(current_url, location)
                    redirect_count += 1
                    continue
                break

        elapsed_ms = int(round((time.perf_counter() - started) * 1000))
        status_code = response.status_code if response is not None else None

        if status_code is not None and _is_expected_status(status_code, req.expected_status_codes) and response is not None:
            has_checks, passed, fail_cat, detail_msg = _evaluate_content_and_redirect(
                req, response, current_url, redirect_count
            )
            if has_checks and not passed:
                return MonitoringCheckResult(
                    website_id=req.website_id,
                    http_status_code=status_code,
                    response_time_ms=elapsed_ms,
                    is_up=False,
                    error_message=detail_msg,
                    failure_category=fail_cat,
                    request_method=method,
                    final_url=current_url,
                    redirect_count=redirect_count,
                    content_check_passed=False,
                    content_check_details=detail_msg,
                    checked_at=checked_at,
                )

            return MonitoringCheckResult(
                website_id=req.website_id,
                http_status_code=status_code,
                response_time_ms=elapsed_ms,
                is_up=True,
                request_method=method,
                final_url=current_url,
                redirect_count=redirect_count,
                content_check_passed=passed if has_checks else None,
                content_check_details=detail_msg if has_checks else None,
                checked_at=checked_at,
            )

        if status_code is not None:
            if 500 <= status_code <= 599:
                category = "HTTP 5xx"
            elif 400 <= status_code <= 499:
                category = "HTTP 4xx"
            else:
                category = "Unexpected Status Code"

            return MonitoringCheckResult(
                website_id=req.website_id,
                http_status_code=status_code,
                response_time_ms=elapsed_ms,
                is_up=False,
                error_message=f"Received HTTP {status_code} ({response.reason_phrase if response else 'Unexpected'})",
                failure_category=category,
                request_method=method,
                final_url=current_url,
                redirect_count=redirect_count,
                checked_at=checked_at,
            )

        return MonitoringCheckResult(
            website_id=req.website_id,
            http_status_code=None,
            response_time_ms=elapsed_ms,
            is_up=False,
            error_message="No HTTP response received",
            failure_category="Connection Error",
            request_method=method,
            final_url=current_url,
            redirect_count=redirect_count,
            checked_at=checked_at,
        )

    except Exception as exc:
        elapsed_ms = int(round((time.perf_counter() - started) * 1000))
        category, message = _classify_exception(exc)
        return MonitoringCheckResult(
            website_id=req.website_id,
            http_status_code=None,
            response_time_ms=elapsed_ms,
            is_up=False,
            error_message=message,
            failure_category=category,
            request_method=method,
            final_url=current_url,
            redirect_count=redirect_count,
            checked_at=checked_at,
        )


async def perform_batch_checks(requests_list: list[MonitoringCheckRequest]) -> list[MonitoringCheckResult]:
    semaphore = asyncio.Semaphore(settings.MAX_CONCURRENT_CHECKS)

    async def _bounded_check(item: MonitoringCheckRequest) -> MonitoringCheckResult:
        async with semaphore:
            return await perform_check(item)

    return await asyncio.gather(*[_bounded_check(item) for item in requests_list])
