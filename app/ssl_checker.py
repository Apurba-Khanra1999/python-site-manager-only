import asyncio
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

from pydantic import BaseModel

from app.security import DNSResolutionFailedError, SSRFBlockedError, validate_and_resolve_url


class SslCheckRequest(BaseModel):
    website_id: int | None = None
    url: str
    timeout: int = 10


class SslCheckResult(BaseModel):
    website_id: int | None = None
    ssl_status: str  # valid | expiring | critical | not_applicable
    is_valid: bool
    hostname_match: bool
    expires_at: str | None = None
    days_remaining: int | None = None
    issuer: str | None = None
    error_message: str | None = None
    checked_at: str


def _parse_issuer(cert: dict) -> str | None:
    issuer_tuples = cert.get("issuer", ())
    attrs: dict[str, str] = {}
    for rdn in issuer_tuples:
        for key, val in rdn:
            attrs[key] = val
    return attrs.get("organizationName") or attrs.get("commonName")


def classify_ssl_expiry_status(days_remaining: int, is_valid: bool, hostname_match: bool) -> str:
    if not is_valid or not hostname_match or days_remaining <= 3:
        return "critical"
    if days_remaining <= 30:
        return "expiring"
    return "valid"


def _sync_ssl_inspect(url: str, timeout: int, website_id: int | None) -> SslCheckResult:
    checked_at = datetime.now(timezone.utc).isoformat()
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()

    if scheme != "https":
        return SslCheckResult(
            website_id=website_id,
            ssl_status="not_applicable",
            is_valid=False,
            hostname_match=False,
            error_message="Website does not use HTTPS.",
            checked_at=checked_at,
        )

    hostname = (parsed.hostname or "").strip("[]")
    port = parsed.port or 443

    try:
        _, resolved_ips = validate_and_resolve_url(url)
    except (SSRFBlockedError, DNSResolutionFailedError) as exc:
        return SslCheckResult(
            website_id=website_id,
            ssl_status="critical",
            is_valid=False,
            hostname_match=False,
            error_message=str(exc),
            checked_at=checked_at,
        )

    connect_host = resolved_ips[0] if resolved_ips else hostname
    ctx = ssl.create_default_context()

    try:
        with socket.create_connection((connect_host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()

        not_after_str = cert.get("notAfter")
        expires_at_iso = None
        days_remaining = None
        if not_after_str:
            dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            expires_at_iso = dt.isoformat()
            days_remaining = (dt.date() - datetime.now(timezone.utc).date()).days

        issuer = _parse_issuer(cert)
        status_label = classify_ssl_expiry_status(
            days_remaining if days_remaining is not None else 0,
            is_valid=True,
            hostname_match=True,
        )

        return SslCheckResult(
            website_id=website_id,
            ssl_status=status_label,
            is_valid=True,
            hostname_match=True,
            expires_at=expires_at_iso,
            days_remaining=days_remaining,
            issuer=issuer,
            error_message=None,
            checked_at=checked_at,
        )

    except ssl.SSLCertVerificationError as exc:
        msg = str(exc)
        lower_msg = msg.lower()
        hostname_match = not (
            "hostname" in lower_msg
            or "doesn't match" in lower_msg
            or "mismatch" in lower_msg
            or "ip address" in lower_msg
            or getattr(exc, "verify_code", None) == 62
        )
        is_expired = "expired" in lower_msg or getattr(exc, "verify_code", None) == 10

        return SslCheckResult(
            website_id=website_id,
            ssl_status="critical",
            is_valid=False,
            hostname_match=hostname_match,
            days_remaining=-1 if is_expired else None,
            error_message=f"SSL verification failed: {exc.verify_message if hasattr(exc, 'verify_message') and exc.verify_message else msg}",
            checked_at=checked_at,
        )
    except Exception as exc:
        return SslCheckResult(
            website_id=website_id,
            ssl_status="critical",
            is_valid=False,
            hostname_match=False,
            error_message=f"SSL connection failed: {exc}",
            checked_at=checked_at,
        )


async def check_ssl_certificate(req: SslCheckRequest) -> SslCheckResult:
    return await asyncio.to_thread(_sync_ssl_inspect, req.url, req.timeout, req.website_id)
