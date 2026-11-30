import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel

from app.config import settings

MULTI_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "co.in", "org.in", "net.in", "in",
    "com.br", "com.mx", "co.jp", "co.nz", "co.za",
}


class DomainLookupRequest(BaseModel):
    website_id: int | None = None
    url: str


class DomainLookupResult(BaseModel):
    website_id: int | None = None
    domain_name: str | None = None
    expires_at: str | None = None
    days_remaining: int | None = None
    registrar: str | None = None
    expiry_status: str  # verified | estimated | unverified | not_applicable
    rdap_source: str | None = None
    error_message: str | None = None
    checked_at: str


def extract_registrable_domain(raw_url: str) -> str | None:
    text = raw_url.strip()
    if "://" not in text:
        text = "https://" + text
    parsed = urlparse(text)
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return None

    try:
        ipaddress.ip_address(host.strip("[]"))
        return None
    except ValueError:
        pass

    parts = host.split(".")
    if len(parts) <= 2:
        return host

    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _extract_registrar_from_entities(entities: list[dict]) -> str | None:
    for entity in entities:
        roles = [r.lower() for r in entity.get("roles", [])]
        if "registrar" not in roles:
            continue

        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn" and prop[3]:
                    return str(prop[3]).strip()

        if entity.get("handle"):
            return str(entity["handle"]).strip()
    return None


def parse_rdap_payload(data: dict, domain: str, source: str = "rdap.org", website_id: int | None = None) -> DomainLookupResult:
    checked_at = datetime.now(timezone.utc).isoformat()
    events = data.get("events", []) or []
    registrar = _extract_registrar_from_entities(data.get("entities", []) or [])

    expiration_iso = None
    expiry_status = "unverified"

    for ev in events:
        action = (ev.get("eventAction") or "").lower()
        if action == "expiration" and ev.get("eventDate"):
            expiration_iso = ev["eventDate"]
            expiry_status = "verified"
            break

    if not expiration_iso:
        for ev in events:
            action = (ev.get("eventAction") or "").lower()
            if "expir" in action and ev.get("eventDate"):
                expiration_iso = ev["eventDate"]
                expiry_status = "estimated"
                break

    days_remaining = None
    normalized_expires = None
    if expiration_iso:
        try:
            dt = datetime.fromisoformat(expiration_iso.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            normalized_expires = dt.isoformat()
            days_remaining = (dt.date() - datetime.now(timezone.utc).date()).days
        except ValueError:
            expiry_status = "unverified"

    return DomainLookupResult(
        website_id=website_id,
        domain_name=domain,
        expires_at=normalized_expires,
        days_remaining=days_remaining,
        registrar=registrar,
        expiry_status=expiry_status,
        rdap_source=source,
        error_message=None if normalized_expires else "Registry RDAP response did not include an expiration date.",
        checked_at=checked_at,
    )


async def lookup_domain_expiry(req: DomainLookupRequest) -> DomainLookupResult:
    checked_at = datetime.now(timezone.utc).isoformat()
    domain = extract_registrable_domain(req.url)

    if not domain:
        return DomainLookupResult(
            website_id=req.website_id,
            domain_name=None,
            expiry_status="not_applicable",
            error_message="Target is an IP address or invalid domain; domain expiry is not applicable.",
            checked_at=checked_at,
        )

    rdap_url = f"https://rdap.org/domain/{domain}"
    try:
        async with httpx.AsyncClient(
            timeout=12.0,
            follow_redirects=True,
            headers={"User-Agent": settings.USER_AGENT, "Accept": "application/rdap+json, application/json"},
        ) as client:
            resp = await client.get(rdap_url)
            if resp.status_code == 200:
                return parse_rdap_payload(resp.json(), domain, source=str(resp.url), website_id=req.website_id)

            return DomainLookupResult(
                website_id=req.website_id,
                domain_name=domain,
                expiry_status="unverified",
                rdap_source=rdap_url,
                error_message=f"RDAP lookup returned HTTP {resp.status_code}",
                checked_at=checked_at,
            )
    except Exception as exc:
        return DomainLookupResult(
            website_id=req.website_id,
            domain_name=domain,
            expiry_status="unverified",
            rdap_source=rdap_url,
            error_message=f"RDAP lookup failed: {exc}",
            checked_at=checked_at,
        )
