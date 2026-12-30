# m1-ethical-hacking-audit

Préparation d'un audit de sécurité — laboratoire isolé OWASP Juice Shop (M1 Cybersécurité, Projet 1).

**Équipe :** Laidi Mohammed (monôme, travail individuel) · **Encadrant :** équipe pédagogique
M1 Sécurité Informatique, Université Oran 1 · **Dépôt public :**
`https://github.com/LaidiMohammed/m1-ethical-hacking-audit`

> **Ethics first.** All traffic MUST stay on `127.0.0.1` or `192.168.56.x`, port `3000` only. No real target, no real credentials, no internet-facing scan. The RoE gatekeeper in `src/roe.py` enforces this programmatically and aborts on any out-of-scope URL.

## 1. Structure

```
m1-ethical-hacking-audit/
├── AGENTS.md
├── requirements.txt
├── docs/fiche_technique.md
├── lab_setup/docker-compose.yml
├── src/
│   ├── __init__.py
│   ├── roe.py                 # Rules of Engagement gatekeeper
│   ├── evidence.py            # schema, redaction, normalization
│   ├── checks.py              # 3 targeted low-impact checks
│   └── audit_automation.py    # CLI entry point
├── results/                   # generated: raw/, normalized/, rapport_preuve.md, audit.log
└── topology/                  # lab diagram
```

## 2. Versions (documented for reproducibility)

| Component | Version |
|---|---|
| Python | 3.12.10 (tested) — 3.10+ required |
| requests | 2.31.0 (pinned) |
| Docker Engine | 24+ / Docker Desktop |
| OWASP Juice Shop | `bkimminich/juice-shop@sha256:c8288fd8…` (digest pinned) |
| Ollama models | `qwen2.5-coder:7b`, `deepseek-r1:8b` (local, optional aid) |

Pinned digest (verified 23/12/2026): `bkimminich/juice-shop@sha256:c8288fd89be5f223479806211603c3de10c62fc650bba101772f2aef5abeef0d`.

## 3. Setup (copy-pasteable)

```bash
python -m venv .venv
source .venv/bin/activate          # Windows Git Bash: source .venv/Scripts/activate
pip install -r requirements.txt

# Start the isolated lab: bound to loopback ONLY
docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop@sha256:c8288fd89be5f223479806211603c3de10c62fc650bba101772f2aef5abeef0d
curl -I http://127.0.0.1:3000
```

## Dashboard (Streamlit)

```bash
pip install -r requirements.txt
streamlit run dashboard/app.py --server.address 127.0.0.1
# Opens http://127.0.0.1:8501 (loopback only)
```

The dashboard reads only `results/normalized/evidence.jsonl`, `results/audit.log` and `topology/network_diagram.png`. Features:
- Findings table with severity badges (200 green, 401 yellow, 403/500 red, reflection orange)
- Metric cards (checks run, findings, evidence SHA-256, run timestamp)
- RoE scope panel (scope, window, stop conditions)
- Host-only topology diagram (`topology/network_diagram.png`)
- Audit log tail (last 10 lines) and CSV download

No network calls are made by the UI.

## 4. Run the automation

```bash
python src/audit_automation.py \
  --target http://127.0.0.1:3000 \
  --checks health,login_probe,search_reflection \
  --delay 0.5 --timeout 5
```

Options: `--output results` changes the output directory. An out-of-scope target exits with code `2` and prints `ROE VIOLATION` — this is the intended safety behavior.

### What the 3 checks do

| Check | Request | Data used |
|---|---|---|
| `health` | `GET /` | Passive fingerprint (title + headers) |
| `login_probe` | `POST /rest/user/login` | One synthetic credential `probe-user@example.invalid` |
| `search_reflection` | `GET /rest/products/search?q=<benign-marker>` | Random benign marker, no payload |

No brute force, no active exploit payload, no third-party host.

## 5. Outputs

- `results/raw/*.json` — raw (redacted) response artifacts, with SHA-256 of the original body.
- `results/normalized/evidence.jsonl` — one normalized record per check.
- `results/normalized/evidence.csv` — flat export.
- `results/rapport_preuve.md` — French table separating **fait observé / hypothèse / limite**.
- `results/audit.log` — dated execution trace.

## 6. Reproducibility checklist

- [ ] Image tag/digest recorded above.
- [ ] Python and `requests` versions recorded above.
- [ ] Exact command line recorded in the report.
- [ ] Seeds/timestamps: timestamps are UTC; check order is fixed by `--checks`.
- [ ] RoE rejection tested: `python src/audit_automation.py --target http://example.com` must exit `2`.

## 7. Limitations

Fingerprinting is passive; a single synthetic login request proves nothing about authentication strength; reflection in a raw SPA response is not proof of XSS. All conclusions in the report are labeled as hypotheses and must be verified manually inside the lab.

## 8. Résultats mesurés (21/12/2026)

| Check | Statut | Durée | Fait observé |
|---|---:|---:|---|
| `health` (`GET /`) | 200 | 22,32 ms | `text/html; charset=UTF-8`, 9 984 octets, marqueur Juice Shop présent |
| `login_probe` (`POST /rest/user/login`) | 401 | 66,58 ms | `Invalid email or password.`, 26 octets, token absent |
| `search_reflection` (`GET /rest/products/search?q=...`) | 200 | 35,73 ms | marqueur non reflété, 26 963 octets |

Campagne du 21/12/2026 (accès direct). Le rapport (`docs/rapport_technique.md` §6) présente
la campagne distincte du 22/12/2026 via le proxy durci (24,06 / 107,26 / 69,68 ms).

The RoE gatekeeper accepted `127.0.0.1:3000`; no request left the host. The container is bound to `127.0.0.1:3000` only (`docker port juice-shop` → `3000/tcp -> 127.0.0.1:3000`). Primary output is `results/normalized/evidence.jsonl` (3 records); there is no `audit_findings.json`. Evidence: `results/raw/`, `results/normalized/evidence.jsonl`, `results/audit.log`, `results/rapport_preuve.md`. Report: `docs/rapport_technique.md`. Topology: `topology/network_diagram.md`.

## 9. Update 22/12/2026 - hardened proxy and header check

- Lab topology changed: Juice Shop now listens on `127.0.0.1:3001` (container port 3000) and a hardened nginx reverse proxy serves `127.0.0.1:3000` (config: `config/nginx-p1-proxy.conf`, Docker network `p1lab`).
- New evidence tool: `src/header_audit.py` (security headers + SHA-256 of the response body).
- Before/after evidence: `results/header_checks/before_direct.json`, `after_proxy.json`; summary in `results/header_checks/mitigation_before_after.md`.
- New documents: `docs/ROE.md`, `docs/AUDIT_PLAN.md`, `docs/LAB_COMPARISON.md`, `DEMO.md`.
- `results/audit.log` is now tracked (required evidence).
- Animated presentation dashboard (static HTML, data from `results/`): `dashboard/animated_dashboard.html`.

## 10. Update 30/12/2026 - 4th check, conceptual analysis & demo

- New 4th check in `src/checks.py`: `security_headers` (passive read of CSP, X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy, HSTS). Run with:
  ```bash
  python src/audit_automation.py --target http://127.0.0.1:3000 \
    --checks health,login_probe,search_reflection,security_headers --delay 0.5 --timeout 5
  ```
- `docs/analyse_conceptuelle_injection.md`: conceptual (non-executed) analysis of A03 Injection and
  A05 Misconfiguration, strictly separating observed facts / hypotheses / limits.
- `DEMO.md`: 3–5 min walkthrough including the RoE negative test (`--target http://example.com` → exit 2).
- `LICENSE`: MIT.

