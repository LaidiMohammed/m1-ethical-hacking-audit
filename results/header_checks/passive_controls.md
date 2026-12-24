# Contrôles passifs supplémentaires — en-têtes et cookies (24/12/2026)

Comparaison directe (application seule, `127.0.0.1:3001`) vs proxy durci
(`127.0.0.1:3000`), relevés par `src/header_audit.py` le 2026-12-24 (GET `/` anonyme).
Corps de réponse identique entre les deux relevés : **true**
(SHA-256 : `e3a20390f6322536ab263894e45906ca7e58f167220bd0db577020deaf8103b9`).

| Point | Direct (3001) | Proxy durci (3000) |
|---|---|---|
| Statut HTTP | 200 | 200 |
| Server | absent | nginx |
| Content-Security-Policy | absent | default-src 'self' 'unsafe-inline' 'unsafe-eval' data: blob:; |
| Referrer-Policy | absent | no-referrer |
| X-Frame-Options | SAMEORIGIN | SAMEORIGIN |
| X-Content-Type-Options | nosniff | nosniff |
| Strict-Transport-Security | absent | absent |
| Access-Control-Allow-Origin | * | * |
| Cookie(s) émis (Set-Cookie) | aucun | aucun |

## Lecture pour l'audit

- **Cookies** : aucun `Set-Cookie` émis sur un `GET /` anonyme (ni en direct, ni via le
  proxy) — les attributs HttpOnly/Secure/SameSite ne sont donc pas applicables à cette
  réponse ; ils ne pourraient être statués que sur une réponse authentifiée (hors périmètre passif).
- **HSTS** : absent des deux côtés — non applicable en l'état : le labo est en HTTP
  sans terminaison TLS ; exiger HSTS supposerait d'abord un certificat.
- **CORS** : `Access-Control-Allow-Origin: *` (émis par
  l'application, traversant le proxy) — politique permissive à discuter en recommandation,
  sans preuve d'exploitation dans le périmètre passif.
- Le proxy ajoute CSP + Referrer-Policy et masque la version du serveur, corps inchangé.
