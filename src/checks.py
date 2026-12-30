"""Targeted, low-impact checks against the isolated OWASP Juice Shop lab.

Every check is passive or uses a single synthetic request. No brute force, no
real credentials, no exploitation of third-party systems. All URLs are re-
validated through the RoE gatekeeper immediately before the request.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

import requests

from .roe import RoEViolation, validate_target

CHECK_REGISTRY: Dict[str, Callable[..., "CheckOutcome"]] = {}

# Fictitious synthetic credentials declared in docs/ROE.md and the technical report.
# No real account, no real password, no brute force: exactly one probe request.
SYNTHETIC_EMAIL = "probe-user@example.invalid"
SYNTHETIC_PASSWORD = "Probe-Password-123!"


def register(name: str) -> Callable:
    """Register a check function under a stable identifier."""

    def decorator(func: Callable) -> Callable:
        CHECK_REGISTRY[name] = func
        return func

    return decorator


@dataclass
class CheckOutcome:
    """Raw outcome of one check, before normalization."""

    method: str
    path: str
    status_code: Optional[int]
    duration_ms: float
    request_headers: Dict[str, str]
    response_headers: Dict[str, str]
    body: bytes
    observed_facts: str
    hypothesis: str
    limitations: str


def _send(
    session: requests.Session,
    base_url: str,
    method: str,
    path: str,
    timeout: float,
    **kwargs: Any,
) -> CheckOutcome:
    """Perform one RoE-validated HTTP request and build a CheckOutcome."""
    url = validate_target(base_url.rstrip("/") + path)
    started = time.perf_counter()
    response = session.request(
        method, url, timeout=timeout, allow_redirects=False, **kwargs
    )
    duration_ms = (time.perf_counter() - started) * 1000.0
    return CheckOutcome(
        method=method,
        path=path,
        status_code=response.status_code,
        duration_ms=round(duration_ms, 2),
        request_headers=dict(response.request.headers),
        response_headers=dict(response.headers),
        body=response.content,
        observed_facts="",
        hypothesis="",
        limitations="",
    )


@register("health")
def check_health(session: requests.Session, base_url: str, timeout: float) -> CheckOutcome:
    """Passive fingerprint of the local Juice Shop instance."""
    outcome = _send(session, base_url, "GET", "/", timeout)
    body_text = outcome.body.decode("utf-8", errors="replace")
    has_marker = "juice-shop" in body_text.lower() or "juice shop" in body_text.lower()
    outcome.observed_facts = (
        f"GET / returned HTTP {outcome.status_code} in {outcome.duration_ms} ms; "
        f"Content-Type={outcome.response_headers.get('Content-Type', 'n/a')}; "
        f"body={len(outcome.body)} bytes; Juice Shop marker={'present' if has_marker else 'absent'}."
    )
    outcome.hypothesis = (
        "The local service is very likely OWASP Juice Shop (fingerprint based on "
        "HTML title and response headers only)."
    )
    outcome.limitations = (
        "Passive fingerprint only; no version reliably disclosed, no vulnerability "
        "proven, and no request left the isolated lab."
    )
    return outcome


@register("login_probe")
def check_login_probe(session: requests.Session, base_url: str, timeout: float) -> CheckOutcome:
    """One synthetic-credential probe of the local authentication endpoint."""
    payload = {"email": SYNTHETIC_EMAIL, "password": SYNTHETIC_PASSWORD}
    outcome = _send(
        session, base_url, "POST", "/rest/user/login", timeout,
        json=payload, headers={"Content-Type": "application/json"},
    )
    body_text = outcome.body.decode("utf-8", errors="replace")
    outcome.observed_facts = (
        f"POST /rest/user/login with one synthetic credential returned HTTP "
        f"{outcome.status_code}; response={len(outcome.body)} bytes; "
        f"token-like field={'present' if 'token' in body_text.lower() else 'absent'}."
    )
    outcome.hypothesis = (
        "The authentication endpoint is reachable and appears to use a token-based "
        "response. This is an observation of shape, not proof of a broken auth flaw."
    )
    outcome.limitations = (
        "A single fabricated credential was used: no brute force, no credential "
        "stuffing, no real account. Nothing can be concluded about authentication strength."
    )
    return outcome


@register("search_reflection")
def check_search_reflection(session: requests.Session, base_url: str, timeout: float) -> CheckOutcome:
    """Check whether a benign marker is reflected by the local search endpoint."""
    marker = "m1audit" + uuid.uuid4().hex[:8]
    path = f"/rest/products/search?q={marker}"
    outcome = _send(session, base_url, "GET", path, timeout)
    body_text = outcome.body.decode("utf-8", errors="replace")
    reflected = marker.lower() in body_text.lower()
    outcome.observed_facts = (
        f"GET /rest/products/search?q=<benign-marker> returned HTTP "
        f"{outcome.status_code}; marker reflected in raw response={'yes' if reflected else 'no'}; "
        f"response={len(outcome.body)} bytes."
    )
    outcome.hypothesis = (
        "If the marker is reflected, the endpoint has an input-reflection surface "
        "that would need manual verification for injection. If not reflected, no "
        "conclusion can be drawn (the search UI is client-side)."
    )
    outcome.limitations = (
        "No active payload was injected and no JavaScript was executed; reflection "
        "in a raw HTTP body is neither necessary nor sufficient to prove XSS."
    )
    return outcome


@register("security_headers")
def check_security_headers(session: requests.Session, base_url: str, timeout: float) -> CheckOutcome:
    """Passive read of security-relevant response headers on the local lab proxy."""
    outcome = _send(session, base_url, "GET", "/", timeout)
    expected = (
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "strict-transport-security",
    )
    present = [h for h in expected if h in outcome.response_headers]
    missing = [h for h in expected if h not in outcome.response_headers]
    outcome.observed_facts = (
        f"GET / returned HTTP {outcome.status_code}; security headers present="
        f"{', '.join(present) if present else 'none'}; missing="
        f"{', '.join(missing) if missing else 'none'}."
    )
    outcome.hypothesis = (
        "Absence of CSP / X-Frame-Options / HSTS on the proxy suggests a "
        "default-hardening gap; must be checked against the lab threat model."
    )
    outcome.limitations = (
        "Header presence does not prove correct policy values; no browser "
        "enforcement was tested and no request left the isolated lab."
    )
    return outcome


def build_session(timeout: float) -> requests.Session:
    """Create a hardened session: no proxy env, no redirects, fixed UA."""
    session = requests.Session()
    session.trust_env = False  # ignore HTTP_PROXY/HTTPS_PROXY environment variables
    session.max_redirects = 0
    session.headers.update({
        "User-Agent": "M1-EthicalHacking-Audit/1.0 (educational, isolated lab)",
        "Accept": "*/*",
    })
    return session


def run_check(
    name: str, session: requests.Session, base_url: str, timeout: float
) -> CheckOutcome:
    """Dispatch a registered check by name."""
    if name not in CHECK_REGISTRY:
        raise KeyError(f"Unknown check '{name}'. Available: {sorted(CHECK_REGISTRY)}")
    return CHECK_REGISTRY[name](session, base_url, timeout)
