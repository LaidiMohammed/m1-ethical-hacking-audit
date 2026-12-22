"""Streamlit dashboard for the P1 host-only audit evidence.

Reads results/normalized/evidence.jsonl and results/audit.log only.
No network calls, no external data, no raw credentials.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "results" / "normalized" / "evidence.jsonl"
AUDIT_LOG = ROOT / "results" / "audit.log"

st.set_page_config(page_title="P1 — Juice Shop Audit", layout="wide")
st.title("P1 — OWASP Juice Shop Security Audit (Host-Only Lab)")
st.markdown(
    "**Rules of Engagement:** all traffic is restricted to "
    "`127.0.0.1:3000` only (or the isolated `192.168.56.x` network). "
    "No external target is contacted."
)

if not EVIDENCE.exists():
    st.error(f"Evidence file not found: {EVIDENCE}")
    st.stop()

records = [json.loads(line) for line in EVIDENCE.read_text(encoding="utf-8").splitlines() if line.strip()]


def extract_bytes(record: dict) -> int:
    """Extract the measured response size from observed_facts (no invented values)."""
    text = record.get("observed_facts", "")
    match = re.search(r"(?:body|response)=(\d+)\s+bytes", text)
    return int(match.group(1)) if match else 0


rows = []
for record in records:
    rows.append({
        "check_name": record.get("check_id", ""),
        "http_code": record.get("status_code"),
        "duration_ms": record.get("duration_ms"),
        "bytes": extract_bytes(record),
        "hypothesis": record.get("hypothesis", ""),
        "limit": record.get("limitations", ""),
    })
df = pd.DataFrame(rows)

st.subheader("Checks")
st.dataframe(df, use_container_width=True, hide_index=True)


def color_for(code: int) -> str:
    """Map HTTP codes to the requested colour scheme."""
    if code == 200:
        return "#2e7d32"
    if code == 401:
        return "#b8860b"
    if code in (403, 500):
        return "#c62828"
    return "#555555"


html = ["<table style='width:100%;border-collapse:collapse;font-size:13px'>",
        "<tr><th>Check</th><th>HTTP</th><th>Duration (ms)</th><th>Bytes</th></tr>"]
for row in rows:
    code = row["http_code"] if row["http_code"] is not None else 0
    colour = color_for(code)
    html.append(
        "<tr>"
        f"<td>{row['check_name']}</td>"
        f"<td style='color:{colour};font-weight:bold'>{code}</td>"
        f"<td>{row['duration_ms']}</td>"
        f"<td>{row['bytes']}</td>"
        "</tr>"
    )
html.append("</table>")
st.markdown("".join(html), unsafe_allow_html=True)
st.caption("Green = 200 OK · Yellow = 401 Unauthorized · Red = 403/500")

st.subheader("Audit log (last 10 lines)")
if AUDIT_LOG.exists():
    st.code("\n".join(AUDIT_LOG.read_text(encoding="utf-8").splitlines()[-10:]), language="text")
else:
    st.warning("Audit log not found.")
