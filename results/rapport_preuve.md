# Rapport de preuves — Projet 1 (laboratoire isolé)

- Date UTC : 2026-12-22T20:12:31+00:00
- Périmètre : 127.0.0.1 / 192.168.56.x, port 3000 uniquement.
- Données : environnement local OWASP Juice Shop, aucune cible réelle.

| Vérification | Objectif | Fait observé | Hypothèse | Limite |
|---|---|---|---|---|
| health | Fingerprint the isolated lab instance passively. | GET / returned HTTP 200 in 24.06 ms; Content-Type=text/html; charset=UTF-8; body=9984 bytes; Juice Shop marker=present. | The local service is very likely OWASP Juice Shop (fingerprint based on HTML title and response headers only). | Passive fingerprint only; no version reliably disclosed, no vulnerability proven, and no request left the isolated lab. |
| login_probe | Observe the authentication endpoint with one synthetic credential. | POST /rest/user/login with one synthetic credential returned HTTP 401; response=26 bytes; token-like field=absent. | The authentication endpoint is reachable and appears to use a token-based response. This is an observation of shape, not proof of a broken auth flaw. | A single fabricated credential was used: no brute force, no credential stuffing, no real account. Nothing can be concluded about authentication strength. |
| search_reflection | Check input reflection on the local search endpoint with a benign marker. | GET /rest/products/search?q=<benign-marker> returned HTTP 200; marker reflected in raw response=no; response=26963 bytes. | If the marker is reflected, the endpoint has an input-reflection surface that would need manual verification for injection. If not reflected, no conclusion can be drawn (the search UI is client-side). | No active payload was injected and no JavaScript was executed; reflection in a raw HTTP body is neither necessary nor sufficient to prove XSS. |

## Traçabilité

| Vérification | Statut HTTP | Durée (ms) | SHA-256 (corps brut) | Fichier brut |
|---|---|---|---|---|
| health | 200 | 24.06 | `e3a20390f6322536...` | `results\raw\health_2026-12-22T20-12-30+00-00.json` |
| login_probe | 401 | 107.26 | `db2a02d8daccaff6...` | `results\raw\login_probe_2026-12-22T20-12-30+00-00.json` |
| search_reflection | 200 | 69.68 | `92450a52b96fa1ca...` | `results\raw\search_reflection_2026-12-22T20-12-31+00-00.json` |
