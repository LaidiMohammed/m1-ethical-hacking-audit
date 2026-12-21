#!/usr/bin/env python3
"""Automated evidence collection and normalization for Project 1.

Usage (from the repository root):
    python src/audit_automation.py --target http://127.0.0.1:3000

Produces:
    results/raw/<check>_<timestamp>.json   raw (redacted) response artifacts
    results/normalized/evidence.jsonl      normalized records, one per line
    results/normalized/evidence.csv        flat export for spreadsheets
    results/rapport_preuve.md              French fact/hypothesis/limit report
    results/audit.log                      execution trace

The RoE gatekeeper (src/roe.py) is applied to every target before any request.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
import time
from pathlib import Path
from typing import Dict, List

import requests

try:
    from .checks import CHECK_REGISTRY, build_session, run_check
    from .evidence import (
        EvidenceRecord,
        filter_headers,
        redact,
        sha256_hex,
        utc_now,
    )
    from .roe import RoEViolation, validate_target
except ImportError:  # allow direct execution: python src/audit_automation.py
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from src.checks import CHECK_REGISTRY, build_session, run_check
    from src.evidence import (
        EvidenceRecord,
        filter_headers,
        redact,
        sha256_hex,
        utc_now,
    )
    from src.roe import RoEViolation, validate_target

CHECK_OBJECTIVES: Dict[str, str] = {
    "health": "Fingerprint the isolated lab instance passively.",
    "login_probe": "Observe the authentication endpoint with one synthetic credential.",
    "search_reflection": "Check input reflection on the local search endpoint with a benign marker.",
}


def configure_logging(log_path: Path) -> logging.Logger:
    """Log to both the console and results/audit.log."""
    logger = logging.getLogger("audit")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
    stream = logging.StreamHandler(sys.stdout)
    stream.setFormatter(formatter)
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(stream)
    logger.addHandler(file_handler)
    return logger


def build_record(
    check_id: str,
    target: str,
    outcome,
    raw_file: str,
    error: str | None = None,
) -> EvidenceRecord:
    """Convert a CheckOutcome into a normalized EvidenceRecord."""
    snippet = outcome.body.decode("utf-8", errors="replace")[:2000] if outcome.body else ""
    return EvidenceRecord(
        check_id=check_id,
        objective=CHECK_OBJECTIVES.get(check_id, "Targeted check"),
        target=target,
        method=outcome.method,
        path=outcome.path,
        timestamp_utc=utc_now(),
        status_code=outcome.status_code,
        duration_ms=outcome.duration_ms,
        request_headers=filter_headers(outcome.request_headers, {"user-agent", "accept", "content-type"}),
        response_headers=filter_headers(
            outcome.response_headers,
            {"content-type", "content-length", "server", "x-powered-by", "date", "cache-control"},
        ),
        response_snippet=redact(snippet),
        raw_sha256=sha256_hex(outcome.body),
        raw_file=raw_file,
        observed_facts=outcome.observed_facts,
        hypothesis=outcome.hypothesis,
        limitations=outcome.limitations,
        error=error,
    )


def error_outcome(check_id: str, message: str):
    """Build a minimal outcome when a check fails (so evidence is still recorded)."""
    if __package__:
        from .checks import CheckOutcome
    else:
        from src.checks import CheckOutcome
    return CheckOutcome(
        method="GET",
        path=f"n/a ({check_id})",
        status_code=None,
        duration_ms=0.0,
        request_headers={},
        response_headers={},
        body=b"",
        observed_facts=f"Check failed: {message}",
        hypothesis="No hypothesis: the check did not complete.",
        limitations="Network or RoE error; no conclusion can be drawn from this check.",
    )


def write_artifacts(records: List[EvidenceRecord], output: Path) -> None:
    """Write JSONL, CSV and the French Markdown report."""
    normalized = output / "normalized"
    normalized.mkdir(parents=True, exist_ok=True)

    with (normalized / "evidence.jsonl").open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record.to_dict(), ensure_ascii=False) + "\n")

    with (normalized / "evidence.csv").open("w", encoding="utf-8", newline="") as handle:
        rows = [record.to_csv_row() for record in records]
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    lines = [
        "# Rapport de preuves — Projet 1 (laboratoire isolé)",
        "",
        f"- Date UTC : {utc_now()}",
        "- Périmètre : 127.0.0.1 / 192.168.56.x, port 3000 uniquement.",
        "- Données : environnement local OWASP Juice Shop, aucune cible réelle.",
        "",
        "| Vérification | Objectif | Fait observé | Hypothèse | Limite |",
        "|---|---|---|---|---|",
    ]
    for record in records:
        cells = [
            record.check_id,
            record.objective,
            record.observed_facts,
            record.hypothesis,
            record.limitations,
        ]
        lines.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
    lines += [
        "",
        "## Traçabilité",
        "",
        "| Vérification | Statut HTTP | Durée (ms) | SHA-256 (corps brut) | Fichier brut |",
        "|---|---|---|---|---|",
    ]
    for record in records:
        lines.append(
            f"| {record.check_id} | {record.status_code if record.status_code is not None else 'n/a'} "
            f"| {record.duration_ms} | `{record.raw_sha256[:16]}...` | `{record.raw_file}` |"
        )
    (output / "rapport_preuve.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: List[str] | None = None) -> int:
    """Entry point."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="http://127.0.0.1:3000", help="Authorized local lab URL.")
    parser.add_argument("--output", default="results", help="Output directory.")
    parser.add_argument(
        "--checks",
        default=",".join(CHECK_REGISTRY),
        help="Comma-separated check names (default: all).",
    )
    parser.add_argument("--delay", type=float, default=0.5, help="Delay between checks in seconds.")
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-request timeout in seconds.")
    args = parser.parse_args(argv)

    try:
        target = validate_target(args.target)
    except RoEViolation as exc:
        print(f"ROE VIOLATION — aborted: {exc}", file=sys.stderr)
        return 2

    output = Path(args.output)
    (output / "raw").mkdir(parents=True, exist_ok=True)
    logger = configure_logging(output / "audit.log")
    logger.info("Audit started | target=%s | checks=%s", target, args.checks)

    session = build_session(args.timeout)
    records: List[EvidenceRecord] = []

    for name in [item.strip() for item in args.checks.split(",") if item.strip()]:
        if name not in CHECK_REGISTRY:
            logger.error("Unknown check skipped: %s", name)
            continue
        logger.info("Running check: %s", name)
        try:
            outcome = run_check(name, session, target, args.timeout)
            error = None
        except (RoEViolation, requests.RequestException) as exc:
            logger.warning("Check %s failed: %s", name, exc)
            outcome = error_outcome(name, str(exc))
            error = str(exc)

        stamp = utc_now().replace(":", "-")
        raw_path = output / "raw" / f"{name}_{stamp}.json"
        raw_payload = {
            "check_id": name,
            "timestamp_utc": utc_now(),
            "target": target,
            "method": outcome.method,
            "path": outcome.path,
            "status_code": outcome.status_code,
            "response_headers": outcome.response_headers,
            "body_redacted": redact(outcome.body.decode("utf-8", errors="replace")),
        }
        raw_path.write_text(json.dumps(raw_payload, ensure_ascii=False, indent=2), encoding="utf-8")
        records.append(build_record(name, target, outcome, str(raw_path), error))
        if args.delay > 0:
            time.sleep(args.delay)

    if not records:
        logger.error("No evidence collected.")
        return 1

    write_artifacts(records, output)
    logger.info("Evidence written to %s", output)
    print(f"\nCollected {len(records)} evidence record(s) in '{output}'.")
    print(f"Report: {output / 'rapport_preuve.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
