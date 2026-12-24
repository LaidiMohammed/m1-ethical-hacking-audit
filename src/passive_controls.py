"""Passive header/cookie analysis from header_audit records (direct vs proxy).

Reads results/header_checks/passive_direct_20261224.json and
passive_proxy_20261224.json ; writes results/header_checks/passive_controls.md.
No network access: analysis of already collected evidence only.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIRECT = ROOT / "results" / "header_checks" / "passive_direct_20261224.json"
PROXY = ROOT / "results" / "header_checks" / "passive_proxy_20261224.json"
OUT = ROOT / "results" / "header_checks" / "passive_controls.md"


def parse_set_cookie(headers: dict) -> list[dict]:
    """Parse Set-Cookie attribute flags (case-insensitive header lookup)."""
    raw = None
    for key, value in headers.items():
        if key.lower() == "set-cookie":
            raw = str(value)
            break
    if not raw:
        return []
    cookies = []
    for chunk in raw.split(", "):
        parts = [p.strip() for p in chunk.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0]
        attrs = {p.lower() for p in parts[1:]}
        samesite = next((p.split("=", 1)[1] for p in parts[1:] if p.lower().startswith("samesite=")), None)
        path = next((p.split("=", 1)[1] for p in parts[1:] if p.lower().startswith("path=")), None)
        cookies.append({
            "name": name,
            "httponly": "httponly" in attrs,
            "secure": "secure" in attrs,
            "samesite": samesite,
            "path": path,
        })
    return cookies


def summarize(record: dict) -> dict:
    headers = record.get("headers", {})
    lower = {k.lower(): v for k, v in headers.items()}
    return {
        "label": record.get("label"),
        "url": record.get("url"),
        "status": record.get("status_code"),
        "server": record.get("server"),
        "missing_expected": record.get("missing_expected", []),
        "csp": lower.get("content-security-policy"),
        "referrer_policy": lower.get("referrer-policy"),
        "x_frame_options": lower.get("x-frame-options"),
        "x_content_type_options": lower.get("x-content-type-options"),
        "hsts_present": "strict-transport-security" in lower,
        "acao": lower.get("access-control-allow-origin"),
        "cookies": parse_set_cookie(headers),
        "body_sha256": record.get("body_sha256"),
    }


def main() -> None:
    direct = summarize(json.loads(DIRECT.read_text(encoding="utf-8")))
    proxy = summarize(json.loads(PROXY.read_text(encoding="utf-8")))
    same_body = direct["body_sha256"] == proxy["body_sha256"]

    def cookie_text(summary):
        if not summary["cookies"]:
            return "aucun"
        return "; ".join(
            f"{c['name']} (HttpOnly={c['httponly']}, Secure={c['secure']}, "
            f"SameSite={c['samesite']}, Path={c['path']})" for c in summary["cookies"]
        )

    md = f"""# Contrôles passifs supplémentaires — en-têtes et cookies (24/12/2026)

Comparaison directe (application seule, `127.0.0.1:3001`) vs proxy durci
(`127.0.0.1:3000`), relevés par `src/header_audit.py` le 2026-12-24 (GET `/` anonyme).
Corps de réponse identique entre les deux relevés : **{str(same_body).lower()}**
(SHA-256 : `{direct['body_sha256']}`).

| Point | Direct (3001) | Proxy durci (3000) |
|---|---|---|
| Statut HTTP | {direct['status']} | {proxy['status']} |
| Server | {direct['server'] or 'absent'} | {proxy['server'] or 'absent'} |
| Content-Security-Policy | {direct['csp'] or 'absent'} | {proxy['csp'] or 'absent'} |
| Referrer-Policy | {direct['referrer_policy'] or 'absent'} | {proxy['referrer_policy'] or 'absent'} |
| X-Frame-Options | {direct['x_frame_options'] or 'absent'} | {proxy['x_frame_options'] or 'absent'} |
| X-Content-Type-Options | {direct['x_content_type_options'] or 'absent'} | {proxy['x_content_type_options'] or 'absent'} |
| Strict-Transport-Security | {'present' if direct['hsts_present'] else 'absent'} | {'present' if proxy['hsts_present'] else 'absent'} |
| Access-Control-Allow-Origin | {direct['acao'] or 'absent'} | {proxy['acao'] or 'absent'} |
| Cookie(s) émis (Set-Cookie) | {cookie_text(direct)} | {cookie_text(proxy)} |

## Lecture pour l'audit

- **Cookies** : aucun `Set-Cookie` émis sur un `GET /` anonyme (ni en direct, ni via le
  proxy) — les attributs HttpOnly/Secure/SameSite ne sont donc pas applicables à cette
  réponse ; ils ne pourraient être statués que sur une réponse authentifiée (hors périmètre passif).
- **HSTS** : absent des deux côtés — non applicable en l'état : le labo est en HTTP
  sans terminaison TLS ; exiger HSTS supposerait d'abord un certificat.
- **CORS** : `Access-Control-Allow-Origin: {proxy['acao'] or 'absent'}` (émis par
  l'application, traversant le proxy) — politique permissive à discuter en recommandation,
  sans preuve d'exploitation dans le périmètre passif.
- Le proxy ajoute CSP + Referrer-Policy et masque la version du serveur, corps inchangé.
"""
    OUT.write_text(md, encoding="utf-8")
    print(f"written: {OUT}")
    print(json.dumps({"direct_cookies": direct["cookies"], "proxy_cookies": proxy["cookies"],
                      "same_body": same_body}, ensure_ascii=False))


if __name__ == "__main__":
    main()
