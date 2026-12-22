# Plan d'audit — OWASP Juice Shop (laboratoire local)

Cible : `http://127.0.0.1:3000` (proxy nginx) → `127.0.0.1:3001` (Juice Shop).
Tous les tests sont passifs ou à impact unique, sans charge utile active.

| # | Contrôle | Objectif | Méthode | Outil | Résultat attendu | Risque | Preuve conservée |
|---|---|---|---|---|---|---|---|
| 0 | Inventaire | Établir l'état réel du lab | `docker ps`, `docker port`, `Get-NetTCPConnection -State Listen` | Docker CLI, PowerShell | 3000/3001/8501 en écoute locale | Faible | Section « Environnement » du rapport |
| 1 | `health` | Empreinte passive de la réponse | `GET /` | `src/audit_automation.py` | 200, `text/html`, en-têtes, marqueur Juice Shop | Faible | `results/raw/health_*.json`, `evidence.jsonl` (SHA-256) |
| 2 | `login_probe` | Observer la réponse d'authentification | `POST /rest/user/login` (identifiant synthétique) | `src/audit_automation.py` | 401 `Invalid email or password.`, token absent | Faible | `results/raw/login_probe_*.json`, `evidence.jsonl` |
| 3 | `search_reflection` | Chercher une réflexion de paramètre | `GET /rest/products/search?q=<marqueur>` | `src/audit_automation.py` | 200, marqueur non reflété | Faible | `results/raw/search_reflection_*.json`, `evidence.jsonl` |
| 4 | `header_check` | Vérifier les en-têtes de sécurité | `GET /` puis relevé des en-têtes | `src/header_audit.py` | CSP/Referrer-Policy absents avant correction | Faible | `results/header_checks/before_direct.json`, `after_proxy.json` (SHA-256 du corps) |

## Rejeu après changement correctif
Le contrôle 4 a été rejoué à l'identique après application d'un proxy inverse durci
(`config/nginx-p1-proxy.conf`). Résultats : voir `results/header_checks/mitigation_before_after.md`.

## Critères de sortie
Chaque contrôle est clos par : fait vérifié, hypothèse, risque potentiel, preuve
(SHA-256), limite, et vérification de faux positif.
