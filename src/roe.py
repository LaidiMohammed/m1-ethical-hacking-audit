"""Rules of Engagement (RoE) enforcement.

This module is the single gatekeeper for network access. Every target URL is
validated before any request is emitted, so that all traffic stays inside the
authorized host-only scope (127.0.0.1 or 192.168.56.0/24, port 3000 only).
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

# Explicitly authorized loopback hosts.
ALLOWED_EXPLICIT_HOSTS = {"127.0.0.1", "localhost", "::1"}

# Authorized isolated host-only network (VirtualBox-style).
ALLOWED_SUBNET = ipaddress.ip_network("192.168.56.0/24", strict=False)

# Only the Juice Shop container port is authorized.
ALLOWED_PORTS = {3000}


class RoEViolation(Exception):
    """Raised when a requested target is outside the authorized scope."""


def is_allowed_host(host: str) -> bool:
    """Return True only for loopback or the isolated 192.168.56.x network."""
    host = host.strip().lower().strip("[]")
    if not host:
        return False
    if host in ALLOWED_EXPLICIT_HOSTS:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # DNS names are never accepted: they could resolve outside the lab.
        return False
    if address.is_loopback:
        return True
    return isinstance(address, ipaddress.IPv4Address) and address in ALLOWED_SUBNET


def validate_target(url: str) -> str:
    """Validate a URL against the RoE and return its normalized form."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise RoEViolation(f"Scheme '{parsed.scheme}' is not allowed (use http/https).")
    if parsed.username or parsed.password:
        raise RoEViolation("Credentials embedded in the URL are forbidden.")
    host = (parsed.hostname or "").lower()
    if not is_allowed_host(host):
        raise RoEViolation(
            f"Host '{host}' is OUT OF SCOPE. Authorized: 127.0.0.1 or 192.168.56.x only."
        )
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise RoEViolation(f"Invalid port in target: {exc}") from exc
    if port not in ALLOWED_PORTS:
        raise RoEViolation(f"Port {port} is not authorized (allowed: {sorted(ALLOWED_PORTS)}).")
    if ".." in parsed.path:
        raise RoEViolation("Path traversal sequences are forbidden.")

    display_host = f"[{host}]" if ":" in host else host
    return f"{parsed.scheme}://{display_host}:{port}{parsed.path or '/'}"
