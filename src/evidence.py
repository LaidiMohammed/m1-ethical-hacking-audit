"""Evidence schema, header filtering, redaction and normalization helpers."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict

# Only these headers are kept in the normalized record; secrets are dropped.
SAFE_RESPONSE_HEADERS = {
    "content-type", "content-length", "server", "x-powered-by",
    "date", "cache-control", "location", "last-modified",
}
SAFE_REQUEST_HEADERS = {"user-agent", "accept", "content-type"}

REDACTION_PATTERNS = [
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[EMAIL_REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[JWT_REDACTED]"),
    (re.compile(r"(?i)\b(bearer|token|api[_-]?key)\s+[A-Za-z0-9._~+/-]{8,}"), r"\1 [REDACTED]"),
]


def utc_now() -> str:
    """Return the current UTC time in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 digest of raw bytes for integrity tracking."""
    return hashlib.sha256(data).hexdigest()


def redact(text: str) -> str:
    """Mask potentially sensitive values before writing normalized evidence."""
    for pattern, replacement in REDACTION_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def filter_headers(headers: Dict[str, str], safe_keys: set) -> Dict[str, str]:
    """Keep only non-sensitive headers."""
    return {k: redact(v) for k, v in headers.items() if k.lower() in safe_keys}


@dataclass
class EvidenceRecord:
    """Normalized evidence record following the fact/hypothesis/limit model."""

    check_id: str
    objective: str
    target: str
    method: str
    path: str
    timestamp_utc: str
    status_code: int | None
    duration_ms: float | None
    request_headers: Dict[str, str] = field(default_factory=dict)
    response_headers: Dict[str, str] = field(default_factory=dict)
    response_snippet: str = ""
    raw_sha256: str = ""
    raw_file: str = ""
    observed_facts: str = ""
    hypothesis: str = ""
    limitations: str = ""
    error: str | None = None

    def to_dict(self) -> Dict[str, Any]:
        """Return a JSON-serializable dictionary."""
        return asdict(self)

    def to_csv_row(self) -> Dict[str, str]:
        """Return a flat row suitable for CSV export."""
        row = self.to_dict()
        for key in ("request_headers", "response_headers"):
            row[key] = json.dumps(row[key], ensure_ascii=False, sort_keys=True)
        return {k: "" if v is None else str(v) for k, v in row.items()}
