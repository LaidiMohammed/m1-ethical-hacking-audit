# AGENTS.md — m1-ethical-hacking-audit

## Project goal
Prepare a security audit ("Préparation d'un audit de sécurité") in a strictly
isolated lab: deploy OWASP Juice Shop locally, write the Rules of Engagement
(RoE), perform 2–3 targeted checks, and develop a Python script that collects
and normalizes evidence. Respect the university rubric: 40% theory / 60%
practice, report 4–6 pages, distinguish observed facts / hypotheses / limits,
and document every version, choice and command in the README for reproducibility.

## Tech stack
- Python 3.10+ (evidence collection, normalization, JSON/CSV reporting)
- Docker / Docker Compose (lab isolation)
- OWASP Juice Shop (target application)
- FastAPI (optional local evidence-viewer API)
- Next.js (optional local dashboard)
- Ollama: qwen2.5-coder:7b (scripting), deepseek-r1:8b (analysis/report aid)
- Git + Markdown

## Strict rules (NON-NEGOTIABLE)
- ALL scans MUST target only 127.0.0.1 or 192.168.56.x.
- NEVER scan, probe or exploit any host, domain or IP outside the local
  host-only / isolated network. No internet-facing targets, no real systems.
- Publish no real credentials, tokens or personal data. Use synthetic data only.
- Code comments in English, reports/docs in French.
- Every tool, version, command and result must be recorded in README.md.
- Stop immediately if the scope is exceeded; log the incident in results/.
- Do not write exploit code that targets anything but the isolated lab.

## Conventions
- Keep evidence raw + normalized separately under results/.
- Each check must have: objective, command, observed fact, hypothesis, limit.
- Prefer reproducibility: pinned image tags, requirements.txt, exact commands.
- Reports/docs in French; inline code comments in English.
