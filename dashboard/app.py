"""Streamlit dashboard for P1 host-only audit evidence (read-only).

Unified M1 dark theme. Reads results/normalized/evidence.jsonl and
results/audit.log only; makes no network calls.
"""
from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "results" / "normalized" / "evidence.jsonl"
AUDIT_LOG = ROOT / "results" / "audit.log"
TOPOLOGY = ROOT / "topology" / "network_diagram.png"
RED, ORANGE, YELLOW, GREEN = "#d32f2f", "#f57c00", "#fbc02d", "#388e3c"

st.set_page_config(page_title="P1 — Juice Shop Audit", layout="wide")
st.title(f"M1 Sécurité — P1 OWASP Juice Shop Audit — {date.today().isoformat()}")
st.markdown(
    f"<div style='background:{RED};color:white;padding:10px;border-radius:6px;font-weight:bold'>"
    "LAB HOST-ONLY — 127.0.0.1:3000 — RoE enforced</div>",
    unsafe_allow_html=True,
)
if st.button("Refresh"):
    st.rerun()

if not EVIDENCE.exists():
    st.error(f"Evidence file not found: {EVIDENCE}")
    st.stop()

records = [json.loads(line) for line in EVIDENCE.read_text(encoding="utf-8").splitlines() if line.strip()]
df = pd.DataFrame(records)


def extract_bytes(record: dict) -> int:
    match = re.search(r"(?:body|response)=(\d+)\s+bytes", record.get("observed_facts", ""))
    return int(match.group(1)) if match else 0


def badge(code: int) -> str:
    colour = {200: GREEN, 401: YELLOW, 403: RED, 500: RED}.get(code, "#90a4ae")
    return f"<span style='color:{colour};font-weight:bold'>{code}</span>"


def reflection_badge(record: dict) -> str:
    text = record.get("observed_facts", "")
    if "marker reflected in raw response=yes" in text:
        return f"<span style='color:{ORANGE};font-weight:bold'>REFLECTED</span>"
    if "marker reflected in raw response=no" in text:
        return "<span style='color:#90a4ae'>not reflected</span>"
    return "<span style='color:#90a4ae'>N/A</span>"


findings = pd.DataFrame([{
    "check": r["check_id"],
    "http_code": r["status_code"],
    "duration_ms": r["duration_ms"],
    "bytes": extract_bytes(r),
    "reflection": reflection_badge(r),
    "hypothesis": r["hypothesis"],
    "limit": r["limitations"],
} for r in records])

c1, c2, c3, c4 = st.columns(4)
c1.metric("Checks run", len(records))
c2.metric("Findings", len(records))
c3.metric("Evidence SHA-256", str(records[0].get("raw_sha256", ""))[:12] + "...")
c4.metric("Run timestamp (UTC)", str(records[0].get("timestamp_utc", ""))[:19])

st.subheader("Findings table")
html = ["<table style='width:100%;border-collapse:collapse;font-size:13px'>",
        "<tr><th>Check</th><th>HTTP</th><th>ms</th><th>Bytes</th><th>Reflection</th></tr>"]
for row in findings.itertuples(index=False):
    html.append(
        f"<tr><td>{row.check}</td><td>{badge(int(row.http_code))}</td>"
        f"<td>{row.duration_ms}</td><td>{row.bytes}</td><td>{row.reflection}</td></tr>"
    )
html.append("</table>")
st.markdown("".join(html), unsafe_allow_html=True)
st.caption("Green = 200 · Yellow = 401 · Red = 403/500 · Orange = reflection detected. "
           "Security headers (CSP/HSTS/X-Frame-Options/X-Content-Type-Options) are not captured "
           "by the normalizer and therefore cannot be assessed as present or absent.")

st.dataframe(findings[["check", "http_code", "duration_ms", "bytes", "hypothesis", "limit"]],
             use_container_width=True, hide_index=True)
st.download_button("Download CSV", findings.to_csv(index=False), "p1_findings.csv", "text/csv")

with st.expander("Rules of Engagement — scope and stop conditions"):
    st.markdown(
        "- **Scope:** `127.0.0.1:3000` only (or isolated `192.168.56.0/24`).\n"
        "- **Window:** 21/12/2026, 09:49 UTC, 3 checks, 0.5 s delay.\n"
        "- **Tools:** `audit_automation.py` (requests), `curl` readiness check.\n"
        "- **Stop conditions:** any target outside scope, port != 3000, DNS name, "
        "or path traversal → `src/roe.py` aborts with code 2 (`ROE VIOLATION`)."
    )

if TOPOLOGY.exists():
    st.subheader("Lab topology (host-only)")
    st.image(str(TOPOLOGY), use_container_width=True)

st.subheader("Audit log (last 10 lines)")
if AUDIT_LOG.exists():
    st.code("\n".join(AUDIT_LOG.read_text(encoding="utf-8").splitlines()[-10:]), language="text")
st.caption(f"Evidence: results/normalized/evidence.jsonl — Last run: {records[0].get('timestamp_utc', 'n/a')}")
