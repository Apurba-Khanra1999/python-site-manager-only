import ipaddress
import socket
from urllib.parse import urlparse

from app.config import settings

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
}

CLOUD_METADATA_IPS = {
    "169.254.169.254",
    "100.100.100.200",
    "fd00:ec2::254",
}


class SSRFBlockedError(ValueError):
    """Raised when a URL or resolved IP violates SSRF protection rules."""


class DNSResolutionFailedError(Exception):
    """Raised when a hostname cannot be resolved via DNS."""


def is_ip_blocked(ip_str: str, allow_private: bool = False) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)

    if str(ip_obj) in CLOUD_METADATA_IPS:
        return True

    if allow_private:
        return False

    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def validate_and_resolve_url(url: str, allow_private: bool | None = None) -> tuple[str, list[str]]:
    """
    Validate URL scheme, hostname, and resolved IPs against SSRF rules.
    Returns (normalized_url, resolved_ips).
    """
    if allow_private is None:
        allow_private = settings.ALLOW_PRIVATE_NETWORKS

    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise SSRFBlockedError(f"Unsupported URL scheme: {scheme or 'none'}")

    hostname = (parsed.hostname or "").lower().strip("[]")
    if not hostname:
        raise SSRFBlockedError("URL does not contain a valid hostname.")

    if not allow_private and (
        hostname in BLOCKED_HOSTNAMES
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
    ):
        raise SSRFBlockedError(f"Blocked internal hostname: {hostname}")

    # Direct IP literal check
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if is_ip_blocked(str(ip_obj), allow_private=allow_private):
            raise SSRFBlockedError(f"Blocked private or reserved IP address: {hostname}")
        return url, [str(ip_obj)]
    except ValueError:
        pass

    # Resolve DNS and validate every returned IP address
    port = parsed.port or (443 if scheme == "https" else 80)
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DNSResolutionFailedError(f"DNS resolution failed for {hostname}: {exc}") from exc

    resolved_ips: list[str] = []
    for entry in addr_info:
        sockaddr = entry[4]
        ip_str = sockaddr[0].split("%")[0]
        if is_ip_blocked(ip_str, allow_private=allow_private):
            raise SSRFBlockedError(f"Hostname {hostname} resolved to blocked IP: {ip_str}")
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise DNSResolutionFailedError(f"No IP addresses resolved for {hostname}")

    return url, resolved_ips
