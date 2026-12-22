# Rapport Technique — Projet 1
## Préparation d'un audit de sécurité — OWASP Juice Shop (labo isolé)

**Équipe :** non renseignée (`config/team.yaml`) — **Encadrant :** non renseigné — Date : 22/12/2026

> **Déclaration de périmètre :** tous les tests actifs ont été limités au laboratoire local
> (aucune adresse publique). Cible : `127.0.0.1:3000` uniquement.

---

### 1. Problématique

Comment **préparer** un audit de sécurité crédible, traçable et reproductible sans jamais
sortir d'un laboratoire local ? Le sujet demande un cadre (RoE), un laboratoire isolé, deux
à trois vérifications ciblées, un outil de collecte normalisé et un rapport distinguant
faits, hypothèses et limites. La question directrice : *que peut-on affirmer honnêtement
à partir de quelques requêtes passives, et comment le prouver ?*

### 2. Règles d'Engagement (RoE)

Le document complet est dans `docs/ROE.md`. En résumé :
- **Cible :** `http://127.0.0.1:3000` (proxy nginx durci) → application `127.0.0.1:3001` ; fenêtre du 22/12/2026 ; aucun nom DNS.
- **Autorisé :** `GET /`, `POST /rest/user/login` (identifiant synthétique), `GET /rest/products/search` (marqueur bénin), lecture d'en-têtes, inventaire Docker en lecture.
- **Exclu :** tout hôte non loopback, force brute, DoS, upload, exploitation, modification de l'application.
- **Charge :** une requête par endpoint, 0,5 s d'espacement, 3 contrôles maximum par exécution.
- **Conditions d'arrêt :** refus du garde-fou (`src/roe.py`, code 2), comportement inattendu, incident journalisé.
- **Preuves :** conservées avec SHA-256 dans le dépôt git privé.

Le gatekeeper `is_allowed_host()` n'accepte que la boucle locale (et `192.168.56.0/24`,
non utilisée) ; `validate_target()` vérifie le schéma, l'absence de credentials, le port
3000 et l'absence de `..`. Les noms DNS sont refusés.

### 3. État de l'art ciblé (théorie)

L'OWASP Testing Guide (WSTG) et le PTES fournissent le cadre de préparation : périmètre,
cartographie, tests ciblés, capitalisation des preuves. La surface d'attaque d'une
application web s'aborde par les en-têtes de réponse (CSP, options de frame, transport),
les cookies (`HttpOnly`, `Secure`, `SameSite`) et les points d'entrée utilisateur.

| Contrôle | Catégorie OWASP Top 10 2021 | Question posée |
|---|---|---|
| `health` | **A05:2021 – Security Misconfiguration** | Quelle configuration est exposée par la réponse HTTP ? |
| `login_probe` | **A07:2021 – Authentication Failures** | Comment l'endpoint d'authentification répond-il à un identifiant invalide ? |
| `search_reflection` | **A03:2021 – Injection** | Une entrée utilisateur est-elle reflétée dans la réponse brute ? |

Ces notions servent de grille de lecture : elles ne sont **pas des constats** tant que les
preuves ne les confirment pas. Le cadre est théorique à ~40 % ; l'implémentation
(laboratoire, contrôles, outil) en représente ~60 %.

### 4. Environnement et ressources

| Ressource | Origine / URL | Date d'accès | Version | Licence | Limites |
|---|---|---|---|---|---|
| OWASP Juice Shop | image Docker `bkimminich/juice-shop` (Docker Hub) | 22/12/2026 | image officielle, tag épinglé | MIT (projet OWASP) | cible pédagogique, non représentative d'une app réelle |
| nginx (proxy inverse) | image `nginx:alpine` (Docker Hub) | 22/12/2026 | 1.31.11 (digest `sha256:25a0ee12…`) | BSD-2-Clause | configuration minimale de laboratoire |
| Python | python.org | 22/12/2026 | 3.12.10 | PSF | dépendances épinglées |
| requests | PyPI | 22/12/2026 | 2.31.0 | Apache-2.0 | client HTTP |
| pandas / Streamlit | PyPI | 22/12/2026 | 3.1.2 / 1.68.0 | BSD / Apache-2.0 | dashboard local |
| Docker Engine | docker.com | 22/12/2026 | 29.9.3 | Apache-2.0 | isolation par conteneur |

Le tableau comparatif des environnements possibles (Juice Shop, DVWA, WebGoat) avec les
licences vérifiées est dans `docs/LAB_COMPARISON.md`.

**Inventaire réel du laboratoire (22/12/2026) :**

| Actif | Adresse locale | État |
|---|---|---|
| Proxy nginx (`nginx-p1`) | `127.0.0.1:3000` | en écoute |
| Juice Shop (`juice-shop`) | `127.0.0.1:3001` (port conteneur 3000) | en écoute |
| Dashboard Streamlit | `8501` | en écoute (`::`, voir limites) |

### 5. Méthodologie (40 % théorie / 60 % pratique)

| Phase | Nature | Poids | Contenu |
|---|---|---:|---|
| WSTG, PTES, cadre légal, éthique | Théorie | 40 % | Périmètre, RoE, surface d'attaque |
| Déploiement du lab | Pratique | 20 % | Docker, liaison locale, contrôle HTTP |
| Contrôles ciblés | Pratique | 25 % | `health`, `login_probe`, `search_reflection`, `header_check` |
| Collecte et normalisation | Pratique | 10 % | `audit_automation.py`, JSONL/CSV, SHA-256, rédaction |
| Restitution | Pratique | 5 % | `rapport_preuve.md`, `audit.log`, dashboard |

Le plan d'audit complet (objectif, méthode, outil, résultat attendu, risque, preuve) est
dans `docs/AUDIT_PLAN.md`. Commandes exactes :
```bash
docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
python src/audit_automation.py --target http://127.0.0.1:3000
```

### 6. Expérimentations

**Check `health`** (passif) : `GET /` → HTTP **200**, `Content-Type: text/html; charset=UTF-8`,
**9 984 octets**, **22,32 ms** ; marqueur Juice Shop présent ; en-têtes `Cache-Control`, `Date`.
*Hypothèse :* le service est très probablement OWASP Juice Shop (empreinte par titre).
*Limite :* empreinte passive, aucune version fiable, aucune vulnérabilité prouvée.

**Check `login_probe`** : `POST /rest/user/login` avec `probe-user@example.invalid` →
HTTP **401**, `Invalid email or password.`, **26 octets**, **66,58 ms**, champ token absent.
*Hypothèse :* endpoint joignable, réponse de forme token-based (non confirmée, jeton absent).
*Limite :* un seul identifiant fabriqué, pas de force brute, aucune conclusion sur la solidité.

**Check `search_reflection`** : `GET /rest/products/search?q=m1audit64d47281` → HTTP **200**,
marqueur **non reflété**, **26 963 octets**, **35,73 ms**.
*Hypothèse :* une réflexion éventuelle imposerait une vérification manuelle.
*Limite :* aucun payload actif, aucun JavaScript exécuté (SPA).

**Check `header_check` + changement correctif :** `GET /` relevé avant/après durcissement.
- Avant (accès direct) : `Content-Security-Policy` et `Referrer-Policy` **absents**
  (`X-Frame-Options: SAMEORIGIN` et `X-Content-Type-Options: nosniff` présents), aucun `Server`.
- Changement : proxy inverse durci sur `127.0.0.1:3000` (`config/nginx-p1-proxy.conf`,
  `server_tokens off`, CSP de base, Referrer-Policy), application déplacée sur `3001`.
- Après : **les deux en-têtes manquants sont présents**, `Server: nginx` sans version.
  Le SHA-256 du corps est **identique** avant/après
  (`e3a20390f6322536ab263894e45906ca7e58f167220bd0db577020deaf8103b9`) : le proxy est transparent.
Détail : `results/header_checks/mitigation_before_after.md`.

### 7. Résultats

| Contrôle | Méthode / chemin | Statut | Fait observé | Hypothèse | Limite |
|---|---|---:|---|---|---|
| `health` | `GET /` | 200 | 9 984 octets ; marqueur Juice Shop ; 22,32 ms | très probablement Juice Shop | empreinte passive |
| `login_probe` | `POST /rest/user/login` | 401 | `Invalid email or password.` ; 26 octets ; 66,58 ms | endpoint joignable | identifiant unique |
| `search_reflection` | `GET /rest/products/search?q=…` | 200 | marqueur non reflété ; 26 963 octets ; 35,73 ms | rien sans réflexion | pas de payload actif |
| `header_check` | `GET /` avant/après proxy | 200 | CSP + Referrer-Policy ajoutés ; même hash de corps | proxy durci transparent | CSP permissive |

**Preuves réelles :** `results/normalized/evidence.jsonl` (3 enregistrements),
`evidence.csv`, `results/raw/*.json` (sorties brutes), `results/audit.log` (journal),
`results/header_checks/*.json`. Intégrité : `sha256_hex()` sur chaque corps brut,
en-têtes filtrés (`filter_headers()`), secrets rédigés (`redact()` : e-mails, JWT, bearer/token/api_key).

### 8. Discussion : faits, hypothèses, limites, erreurs possibles

**FAITS OBSERVÉS.** Trois requêtes vers `127.0.0.1:3000` acceptées par le gatekeeper :
codes HTTP 200 / 401 / 200 ; temps 22,32 / 66,58 / 35,73 ms ; marqueur non reflété ;
en-têtes normalisés limités à `Cache-Control`, `Content-Type`, `Content-Length`, `Date`.
Après durcissement, CSP et Referrer-Policy présents, corps identique (SHA-256).

**HYPOTHÈSES.** Empreinte correspondant à OWASP Juice Shop ; endpoint d'authentification
joignable ; une réflexion éventuelle nécessiterait une vérification manuelle. Ces
hypothèses sont explicitement séparées des faits dans `rapport_preuve.md`.

**LIMITES.** Aucun test destructif ni scan hors `127.0.0.1` ; aucun contrôle de correction ;
échantillon de trois tests applicatifs ; le normaliseur ne collecte pas les en-têtes de
sécurité (CSP, `X-Frame-Options`, attributs de cookies) : leur absence ne peut pas être
affirmée depuis ces preuves. Le dashboard Streamlit écoute sur toutes les interfaces
(`::`) : il devrait être lié à `127.0.0.1` (recommandation). La CSP ajoutée est permissive.

**ERREURS POSSIBLES.** Un identifiant synthétique pourrait être rejeté pour une raison
autre qu'un contrôle d'authentification (rate limiting, WAF) ; le marqueur non reflété
pourrait être encodé côté client alors qu'il est reflété côté serveur ; les en-têtes
observés via le proxy ne sont pas ceux de l'application seule. Ces cas sont couverts par
la distinction fait / hypothèse et par la vérification des preuves brutes.

### 9. Recommandations

Non exhaustives et non érigées en constats : maintenir une CSP stricte (retirer
`unsafe-inline`/`unsafe-eval` si possible), `HttpOnly`/`Secure`/`SameSite` sur les cookies
de session, limitation des tentatives d'authentification, validation et encodage des
entrées, liaison du dashboard à `127.0.0.1`, et conservation du proxy durci sur le port 3000.

### 10. Reproductibilité

Docker Engine 29.9.3 ; image `bkimminich/juice-shop` ; Python 3.12.10, `requests==2.31.0`
(épinglé), pandas 3.1.2, Streamlit 1.68.0. Commandes :
`docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop` puis
`python src/audit_automation.py --target http://127.0.0.1:3000` et
`python src/header_audit.py --url http://127.0.0.1:3000 --label <label> --out <fichier>`.
Versions, commandes et hachés SHA-256 consignés dans `README.md`, `results/rapport_preuve.md`
et `results/header_checks/`.

### 11. Éthique

En Algérie, la **loi 18-07** (protection des données personnelles) et le **Code pénal,
articles 394-395** (accès non autorisé, corruption de données) motivent un laboratoire
strictement synthétique. Le périmètre est appliqué deux fois : contractuellement (RoE,
`docs/ROE.md`) et techniquement (`src/roe.py` refuse toute URL hors périmètre avant
l'envoi). Aucune cible réelle, aucun scan Internet, aucune donnée de production. Les trois
contrôles restent passifs ou à impact unique sur un laboratoire synthétique ; aucune
conclusion opérationnelle n'est tirée des hypothèses.
