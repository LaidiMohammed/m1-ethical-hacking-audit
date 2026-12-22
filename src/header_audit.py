"""Record security-relevant HTTP response headers for one URL, with SHA-256 evidence.

Used for the before/after comparison of a corrective change inside the P1 lab.

Usage:
    python src/header_audit.py --url http://127.0.0.1:3000 --label before_direct `
        --out results/header_checks/before_direct.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

EXPECTED = ["content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy"]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    start = time.perf_counter()
    resp = requests.get(args.url, timeout=10)
    elapsed_ms = (time.perf_counter() - start) * 1000
    headers = dict(resp.headers)

    record = {
        "label": args.label,
        "url": args.url,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "status_code": resp.status_code,
        "duration_ms": round(elapsed_ms, 2),
        "body_sha256": hashlib.sha256(resp.content).hexdigest(),
        "server": headers.get("Server") or headers.get("server"),
        "missing_expected": [h for h in EXPECTED if h not in {k.lower() for k in headers}],
        "headers": headers,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "label": record["label"],
        "status": record["status_code"],
        "server": record["server"],
        "missing_expected": record["missing_expected"],
        "body_sha256": record["body_sha256"],
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
