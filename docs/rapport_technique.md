# Rapport Technique — Projet 1
## Préparation d'un audit de sécurité — OWASP Juice Shop (labo isolé)

> **Déclaration de périmètre :** tous les tests actifs ont été limités au laboratoire local
> (aucune adresse publique). Cible : `127.0.0.1:3000` uniquement (plage loopback
> `127.0.0.0/8` ; variante host-only `192.168.56.0/24` acceptée par le garde-fou mais non
> utilisée dans cette session).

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
- **Preuves :** conservées avec SHA-256 dans le dépôt Git public.

Le gatekeeper `is_allowed_host()` n'accepte que la boucle locale (et `192.168.56.0/24`,
non utilisée) ; `validate_target()` vérifie le schéma, l'absence de credentials, le port
3000 et l'absence de `..`. Les noms DNS sont refusés.

| Élément RoE | Contenu |
|---|---|
| Actifs | `127.0.0.1:3000` (proxy), `127.0.0.1:3001` (application), `8501` (dashboard) |
| Autorisé | `GET /`, `POST /rest/user/login` (identifiant synthétique), `GET /rest/products/search` (marqueur bénin), lecture d'en-têtes |
| Exclu | hôtes non loopback, DNS, force brute, DoS, upload, exploitation |
| Charge | 1 requête/endpoint, 0,5 s d'espacement, 3 contrôles maximum |
| Arrêt | refus du garde-fou (code 2), comportement inattendu, incident journalisé |
| Preuves | `results/` + SHA-256, dépôt Git public |

### 3. État de l'art ciblé (théorie)

**Audit de sécurité.** Un audit est une évaluation systématique d'un système selon des
critères explicites (confidentialité, intégrité, disponibilité), distincte d'un test
d'intrusion par son objectif de diagnostic et de conformité plutôt que de démonstration
d'exploitation. La préparation représente la phase la plus structurante : inventaire des
actifs, définition du périmètre, autorisation écrite (RoE), choix des outils et critères
d'arrêt avant toute requête.

**Règles d'Engagement (RoE).** Document contractuel qui fixe les actifs autorisés, les
fenêtres temporelles, les opérations permises et interdites, la charge maximale, les
conditions d'arrêt et la politique de conservation des preuves. Dans un laboratoire
pédagogique isolé, la RoE est appliquée **par le code** (`src/roe.py`) et non seulement
décrite : toute URL hors boucle locale est rejetée avant l'envoi de la requête.

**OWASP WSTG et PTES.** L'OWASP Web Security Testing Guide (WSTG) organise les tests web
en phases (revue de périmètre, cartographie, configuration, authentification, sessions,
injection, etc.) avec des objectifs et des méthodes vérifiables. Le PTES (Penetration
Testing Execution Standard) cadre le processus global en sept phases, de la prémédiation à
la remise de rapport. Notre projet reprend ces deux référentiels à la phase de
**préparation + tests ciblés à faible impact**, sans phase d'exploitation active.

**OWASP Top 10 2021.** Classement consensuel des risques applicatifs les plus critiques.
Trois catégories servent de grille de lecture à nos contrôles :

| Contrôle | Catégorie OWASP Top 10 2021 | Question posée |
|---|---|---|
| `health` | **A05:2021 – Security Misconfiguration** | Quelle configuration est exposée par la réponse HTTP ? |
| `login_probe` | **A07:2021 – Identification and Authentication Failures** | Comment l'endpoint d'authentification répond-il à un identifiant invalide ? |
| `search_reflection` | **A03:2021 – Injection** | Une entrée utilisateur est-elle reflétée dans la réponse brute ? |
| `security_headers` | **A05:2021 – Security Misconfiguration** | Quels en-têtes de défense (CSP, X-Frame-Options, HSTS) sont présents ? |

**Surface HTTP et preuves.** La surface d'attaque d'une application web s'aborde par les
en-têtes de réponse (`Content-Security-Policy`, `X-Frame-Options`,
`Strict-Transport-Security`), les cookies (`HttpOnly`, `Secure`, `SameSite`) et les points
d'entrée utilisateur. Chaque observation est conservée avec un digest SHA-256 du corps
brut et classée en **fait observé / hypothèse / limite** : une empreinte passive ou un
identifiant synthétique ne constituent jamais une preuve de vulnérabilité exploitable.

**Sources citées (consultées le 30/12/2026) :**

| Source | URL | Rôle |
|---|---|---|
| OWASP WSTG v4.2 | https://owasp.org/www-project-web-security-testing-guide/ | Cadre de tests web |
| OWASP Top 10 2021 | https://owasp.org/Top10/ | Grille de catégories de risques |
| PTES (Penetration Testing Execution Standard) | http://www.pentest-standard.org/ | Processus d'audit en 7 phases |
| OWASP Juice Shop (documentation officielle) | https://owasp.org/www-project-juice-shop/ | Choix de la cible pédagogique |
| NIST SP 800-115 (Technical Guide to Information Security Testing) | https://csrc.nist.gov/pubs/sp/800/115/final | Bonnes pratiques de préparation et preuves |

Ces notions servent de grille de lecture : elles ne sont **pas des constats** tant que les
preuves ne les confirment pas. Le cadre théorique représente ~40 % du travail ;
l'implémentation (laboratoire, contrôles, outil) en représente ~60 %.

### 4. Environnement et ressources

| Ressource | Origine / URL | Date d'accès | Version | Licence | Limites |
|---|---|---|---|---|---|
| OWASP Juice Shop | image Docker `bkimminich/juice-shop` (Docker Hub) | 22/12/2026 | image officielle, tag épinglé | MIT (projet OWASP) | cible pédagogique, non représentative d'une app réelle |
| nginx (proxy inverse) | image `nginx:alpine` (Docker Hub) | 22/12/2026 | 1.31.11 (digest `sha256:25a0ee12…`) | BSD-2-Clause | configuration minimale de laboratoire |
| Python | python.org | 22/12/2026 | 3.12.10 | PSF | dépendances épinglées |
| requests | PyPI | 22/12/2026 | 2.31.0 | Apache-2.0 | client HTTP |
| pandas / Streamlit | PyPI | 22/12/2026 | 3.1.2 / 1.68.0 | BSD / Apache-2.0 | dashboard local |
| Docker Engine | docker.com | 22/12/2026 | 29.9.3 | Apache-2.0 | isolation par conteneur |

**Comparatif des environnements envisageables** (détail et liens dans `docs/LAB_COMPARISON.md`,
vérifié le 22/12/2026) :

| Environnement | Version / stack | Licence | Facilité d'installation | Documentation | Raison du choix / rejet |
|---|---|---|---|---|---|
| **OWASP Juice Shop (retenu)** | image `bkimminich/juice-shop` épinglée par digest ; SPA Node.js/Angular | MIT | **1 seul conteneur**, `docker run -p 127.0.0.1:3000:3000`, sans base externe | Documentation OWASP officielle, active | **Retenu** : isolation triviale, licence permissive, surface HTTP moderne adaptée aux contrôles passifs |
| DVWA | PHP / MariaDB, `docker compose up -d` | GPL-3.0 | Compose 2 services (app + base de données) | `github.com/digininja/DVWA` (README + docs/) | Rejeté : complexité supplémentaire (base de données) sans bénéfice pour un audit d'en-têtes |
| WebGoat | Java / Spring Boot, `webgoat/webgoat` | GPL-2.0-or-later | 1 conteneur, 2 ports (8080/9090) | `owasp.org/www-project-webgoat/` | Rejeté : leçons Java orientées exploitation, plus lourd que nécessaire pour la préparation |

**Chronologie des dates du projet** (harmonisée) :
- **21/12/2026** : campagne d'accès direct à `127.0.0.1:3000` (3 contrôles, `results/normalized/evidence.jsonl`).
- **22/12/2026** : fenêtre d'audit RoE, mise en place du proxy nginx durci et campagne via proxy (`results/header_checks/`).
- **24/12/2026** : première exportation PDF (6 pages) et captures `docker ps`.
- **30/12/2026** : ajout du 4e contrôle `security_headers`, de l'analyse conceptuelle, de `DEMO.md` et mise à jour du rapport (§13).

**Inventaire réel du laboratoire (22/12/2026) :**

| Actif | Adresse locale | État |
|---|---|---|
| Proxy nginx (`nginx-p1`) | `127.0.0.1:3000` | en écoute |
| Juice Shop (`juice-shop`) | `127.0.0.1:3001` (port conteneur 3000) | en écoute |
| Dashboard Streamlit | `127.0.0.1:8501` | en écoute (boucle locale uniquement) |

<svg viewBox="0 0 760 215" width="100%" height="auto" font-family="Segoe UI, Arial, sans-serif" role="img" aria-label="Schéma du laboratoire P1">
<defs><marker id="a1" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L8,3 L0,6 Z" fill="#1565c0"/></marker></defs>
<rect x="358" y="8" width="392" height="72" rx="10" fill="none" stroke="#90caf9" stroke-dasharray="5 4"/>
<text x="368" y="22" font-size="11" fill="#1565c0">Réseau Docker p1lab — interne, aucun trafic externe</text>
<g text-anchor="middle">
<rect x="10" y="30" width="150" height="44" rx="10" fill="#e3f2fd" stroke="#1565c0"/><text x="85" y="50" font-size="13" font-weight="bold" fill="#0d47a1">Scripts d'audit</text><text x="85" y="67" font-size="11" fill="#37474f">src/checks.py</text>
<rect x="185" y="30" width="155" height="44" rx="10" fill="#e3f2fd" stroke="#1565c0"/><text x="262" y="50" font-size="13" font-weight="bold" fill="#0d47a1">Garde-fou RoE</text><text x="262" y="67" font-size="11" fill="#37474f">roe.py — hors labo refusé</text>
<rect x="365" y="30" width="170" height="44" rx="10" fill="#1565c0" stroke="#1565c0"/><text x="450" y="50" font-size="13" font-weight="bold" fill="#ffffff">Proxy nginx durci</text><text x="450" y="67" font-size="11" fill="#bbdefb">127.0.0.1:3000</text>
<rect x="575" y="30" width="175" height="44" rx="10" fill="#e3f2fd" stroke="#1565c0"/><text x="662" y="50" font-size="13" font-weight="bold" fill="#0d47a1">Juice Shop</text><text x="662" y="67" font-size="11" fill="#37474f">127.0.0.1:3001 (app.)</text>
<rect x="185" y="125" width="160" height="44" rx="10" fill="#e3f2fd" stroke="#1565c0"/><text x="265" y="145" font-size="13" font-weight="bold" fill="#0d47a1">Dashboard</text><text x="265" y="162" font-size="11" fill="#37474f">127.0.0.1:8501</text>
<rect x="365" y="125" width="180" height="44" rx="10" fill="#1565c0" stroke="#1565c0"/><text x="455" y="145" font-size="13" font-weight="bold" fill="#ffffff">Preuves results/</text><text x="455" y="162" font-size="11" fill="#bbdefb">raw + normalisées · SHA-256</text>
<rect x="575" y="125" width="170" height="44" rx="10" fill="#e3f2fd" stroke="#1565c0"/><text x="660" y="145" font-size="13" font-weight="bold" fill="#0d47a1">Rapport / fiche</text><text x="660" y="162" font-size="11" fill="#37474f">PDF 4 p. / 3 p.</text>
</g>
<g stroke="#1565c0" stroke-width="1.6" fill="none">
<path d="M160 52 H183" marker-end="url(#a1)"/><path d="M340 52 H363" marker-end="url(#a1)"/><path d="M535 52 H573" marker-end="url(#a1)"/>
<path d="M662 74 V102 H455 V123" marker-end="url(#a1)"/>
<path d="M365 147 H347" marker-end="url(#a1)"/><path d="M545 147 H573" marker-end="url(#a1)"/>
</g>
</svg>

*Figure 1 — Schéma du laboratoire P1 : toute requête d'audit passe le garde-fou RoE puis le proxy ; les preuves alimentent le dashboard et le rapport. Aucun trafic ne quitte la machine.*

**Connexions et environnement de développement.** Le labo tourne sous **Docker
Desktop** (démon local), piloté en **CLI** (`docker ps/run/start/network`) : conteneur
`juice-shop` (image épinglée par digest) et proxy `nginx-p1` sur le réseau interne
`p1lab`, publiés uniquement en boucle locale (3000/3001, Figure 2). Les scripts Python
ne parlent qu'en **HTTP vers `127.0.0.1:3000`** (`requests`), après validation de chaque
URL par le garde-fou RoE (`src/roe.py`) — aucune API externe, aucune clé. Le dashboard
Streamlit (8501) lit les fichiers de preuves. **Environnement de développement**
(distinct du runtime) : code et tests écrits avec un assistant local (OpenCode) sous
pilotage de l'étudiant ; les scripts livrés sont autonomes. Un serveur **MCP lecture
seule** du workspace a servi à la relecture externe des fichiers en développement,
jamais à l'exécution de l'audit. Dépôt **GitHub public**
(`LaidiMohammed/m1-ethical-hacking-audit`) pour le versionnage uniquement.

<p><img src="assets/docker_ps.png" width="100%" alt="Capture du terminal docker ps"></p>

*Figure 2 — Capture `docker ps` (24/12/2026) : les deux conteneurs du labo, publiés en
boucle locale uniquement.*

### 5. Méthodologie (40 % théorie / 60 % pratique)

| Phase | Nature | Poids | Contenu |
|---|---|---:|---|
| WSTG, PTES, cadre légal, éthique | Théorie | 40 % | Périmètre, RoE, surface d'attaque |
| Déploiement du lab | Pratique | 20 % | Docker, liaison locale, contrôle HTTP |
| Contrôles ciblés | Pratique | 25 % | `health`, `login_probe`, `search_reflection`, `security_headers` |
| Collecte et normalisation | Pratique | 10 % | `audit_automation.py`, JSONL/CSV, SHA-256, rédaction |
| Restitution | Pratique | 5 % | `rapport_preuve.md`, `audit.log`, dashboard |

Le plan d'audit complet (objectif, méthode, outil, résultat attendu, risque, preuve) est
dans `docs/AUDIT_PLAN.md`. Commandes exactes :
```bash
docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop@sha256:c8288fd89be5f223479806211603c3de10c62fc650bba101772f2aef5abeef0d
python src/audit_automation.py --target http://127.0.0.1:3000 \
  --checks health,login_probe,search_reflection,security_headers --delay 0.5 --timeout 5
```

**Identifiants synthétiques déclarés.** Le contrôle `login_probe` envoie exactement une
requête avec `SYNTHETIC_EMAIL = "probe-user@example.invalid"` et
`SYNTHETIC_PASSWORD = "Probe-Password-123!"`, constantes déclarées dans `src/checks.py` et
dans `docs/ROE.md`. Il s'agit d'un couple **fictif** (domaine `.invalid` réservé par RFC 2606),
sans rapport avec un compte réel ; aucun mot de passe ni credential du laboratoire n'est publié.

### 6. Expérimentations

Valeurs de la campagne du 22/12/2026 (via le proxy durci) ; la campagne distincte du
21/12/2026 figure au `README.md` (§8).

**Check `health`** (passif) : `GET /` → HTTP **200**, `Content-Type: text/html; charset=UTF-8`,
**9 984 octets**, **24,06 ms** ; marqueur Juice Shop présent ; en-têtes `Cache-Control`, `Date`.
*Hypothèse :* le service est très probablement OWASP Juice Shop (empreinte par titre).
*Limite :* empreinte passive, aucune version fiable, aucune vulnérabilité prouvée.

**Check `login_probe`** : `POST /rest/user/login` avec `probe-user@example.invalid` →
HTTP **401**, `Invalid email or password.`, **26 octets**, **107,26 ms**, champ token absent.
*Hypothèse :* endpoint joignable, réponse de forme token-based (non confirmée, jeton absent).
*Limite :* un seul identifiant fabriqué, pas de force brute, aucune conclusion sur la solidité.

**Check `search_reflection`** : `GET /rest/products/search?q=m1auditc9d99fa2` → HTTP **200**,
marqueur **non reflété**, **26 963 octets**, **69,68 ms**.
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

| En-tête | Avant (direct) | Après (proxy durci) |
|---|---|---|
| `Server` | absent | `nginx` (version masquée) |
| `Content-Security-Policy` | absent | `default-src 'self' 'unsafe-inline' 'unsafe-eval' data: blob:;` |
| `Referrer-Policy` | absent | `no-referrer` |
| `X-Frame-Options` | `SAMEORIGIN` | `SAMEORIGIN` (transmis) |
| `X-Content-Type-Options` | `nosniff` | `nosniff` (transmis) |
| SHA-256 du corps | `e3a20390…039b` | `e3a20390…039b` (identique) |

**Contrôles passifs supplémentaires (24/12/2026, `results/header_checks/passive_controls.md`) :**
aucun cookie émis sur `GET /` anonyme, en direct comme via le proxy (attributs
HttpOnly/Secure/SameSite non applicables à cette réponse) ; HSTS absent des deux côtés
(HTTP local sans TLS, non applicable en l'état) ; `Access-Control-Allow-Origin: *` émis
par l'application et transmis par le proxy (politique permissive, discutée en recommandation).

### 7. Résultats

| Contrôle | Méthode / chemin | Statut | Fait observé | Hypothèse | Limite |
|---|---|---:|---|---|---|
| `health` | `GET /` | 200 | 9 984 octets ; marqueur Juice Shop ; 24,06 ms | très probablement Juice Shop | empreinte passive |
| `login_probe` | `POST /rest/user/login` | 401 | `Invalid email or password.` ; 26 octets ; 107,26 ms | endpoint joignable | identifiant unique |
| `search_reflection` | `GET /rest/products/search?q=…` | 200 | marqueur non reflété ; 26 963 octets ; 69,68 ms | rien sans réflexion | pas de payload actif |
| `header_check` | `GET /` avant/après proxy | 200 | CSP + Referrer-Policy ajoutés ; même hash de corps | proxy durci transparent | CSP permissive |

**Preuves réelles :** `results/normalized/evidence.jsonl` (3 enregistrements),
`evidence.csv`, `results/raw/*.json` (sorties brutes), `results/audit.log` (journal),
`results/header_checks/*.json`. Intégrité : `sha256_hex()` sur chaque corps brut,
en-têtes filtrés (`filter_headers()`), secrets rédigés (`redact()` : e-mails, JWT, bearer/token/api_key).

#### 7.1 Tableau structuré des constats (un enregistrement par observation)

| Contrôle | Fait vérifié | Hypothèse | Risque potentiel | Preuve (chemin + SHA-256) | Limite | Contrôle de faux positif |
|---|---|---|---|---|---|---|
| `health` | `GET /` → 200, `text/html; charset=UTF-8`, 9 984 octets, 24,06 ms, marqueur Juice Shop présent | Service très probablement OWASP Juice Shop (titre + en-têtes) | Divulgation d'information mineure (empreinte technologique) | `results/raw/health_2026-12-22T20-12-30+00-00.json` · `e3a20390f6322536ab263894e45906ca7e58f167220bd0db577020deaf8103b9` | Empreinte passive, aucune version fiable | Marqueur recherché dans le corps brut ; en-têtes sur liste blanche ; aucune conclusion au-delà du corps observé |
| `login_probe` | `POST /rest/user/login` (identifiant synthétique) → 401, 26 octets, 107,26 ms, champ token absent | Endpoint joignable ; forme token-based non confirmée (jeton absent) | Énumération d'utilisateurs si messages distincts (non observé) | `results/raw/login_probe_2026-12-22T20-12-30+00-00.json` · `db2a02d8daccaff693da676ed8fb8f44aaf21e58bdb455638a78ac37e44669c6` | Un seul identifiant fabriqué, pas de force brute | Message d'erreur générique observé ; identifiant `probe-user@example.invalid` rédigé ; aucune conclusion sur la solidité |
| `search_reflection` | `GET /rest/products/search?q=m1auditc9d99fa2` → 200, 26 963 octets, 69,68 ms, marqueur non reflété | Si réflexion : surface d'injection à vérifier ; sinon aucune conclusion | XSS/réflexion non exclue (interface SPA) | `results/raw/search_reflection_2026-12-22T20-12-31+00-00.json` · `92450a52b96fa1ca368ceda3bc1e544de4bde4555393aa8b3f1238221e0014a6` | Aucun payload actif, aucun JavaScript exécuté | Marqueur aléatoire unique recherché dans la réponse brute ; absence de réflexion ≠ absence de vulnérabilité |
| `header_check` (avant/après) | Avant : CSP et Referrer-Policy absents. Après proxy durci : présents, `Server: nginx` sans version. SHA-256 du corps identique | Le proxy est transparent ; le durcissement ajoute des en-têtes | Clickjacking / injection de contenu facilités sans CSP (défense en profondeur) | `results/header_checks/before_direct.json`, `after_proxy.json` · corps `e3a20390f6322536ab263894e45906ca7e58f167220bd0db577020deaf8103b9` | CSP permissive ; mesure sur en-têtes seulement | Même URL et même commande avant/après ; hash de corps identique prouve que la différence vient des en-têtes |

#### 7.2 Journal d'audit (extrait de `results/audit.log`)
```text
2026-12-22 21:12:30,149 | INFO | Audit started | target=http://127.0.0.1:3000/ | checks=health,login_probe,search_reflection
2026-12-22 21:12:30,149 | INFO | Running check: health
2026-12-22 21:12:30,681 | INFO | Running check: login_probe
2026-12-22 21:12:31,291 | INFO | Running check: search_reflection
2026-12-22 21:12:31,878 | INFO | Evidence written to results
```
Les deux tentatives du 21/12 à 09:49 contiennent des `WARNING` (« Connection aborted ») : le conteneur fraîchement recréé ne répondait pas encore. Elles restent dans le journal pour traçabilité ; la collecte retenue est celle du 22/12 à 21:12 (heure locale, 20:12 UTC), dont les trois contrôles ont abouti.

#### 7.3 Schéma des preuves normalisées (`evidence.jsonl`)
| Champ | Rôle |
|---|---|
| `check_id` | identifiant du contrôle |
| `objective` | objectif poursuivi |
| `target`, `method`, `path` | cible, verbe HTTP, chemin |
| `timestamp_utc` | horodatage de la requête |
| `status_code`, `duration_ms` | réponse mesurée |
| `request_headers`, `response_headers` | en-têtes filtrés (liste blanche) |
| `response_snippet` | extrait tronqué à 2 000 caractères |
| `raw_sha256`, `raw_file` | intégrité et fichier brut associé |
| `observed_facts`, `hypothesis`, `limitations` | séparation fait / hypothèse / limite |
| `error` | erreur éventuelle |

### 8. Discussion : faits, hypothèses, limites, erreurs possibles

**FAITS OBSERVÉS.** Trois requêtes vers `127.0.0.1:3000` acceptées par le gatekeeper :
codes HTTP 200 / 401 / 200 ; temps 24,06 / 107,26 / 69,68 ms ; marqueur non reflété ;
en-têtes normalisés limités à `Cache-Control`, `Content-Type`, `Content-Length`, `Date`.
Après durcissement, CSP et Referrer-Policy présents, corps identique (SHA-256).

**HYPOTHÈSES.** Empreinte correspondant à OWASP Juice Shop ; endpoint d'authentification
joignable ; une réflexion éventuelle nécessiterait une vérification manuelle. Ces
hypothèses sont explicitement séparées des faits dans `rapport_preuve.md`.

**LIMITES.** Aucun test destructif ni scan hors `127.0.0.1` ; aucun contrôle de correction ;
échantillon de trois tests applicatifs ; le normaliseur ne collecte pas les en-têtes de
sécurité (CSP, `X-Frame-Options`, attributs de cookies) : leur absence ne peut pas être
affirmée depuis ces preuves. Le dashboard Streamlit est lié à `127.0.0.1` uniquement
(`--server.address 127.0.0.1` ; l'ancien écoute sur toutes les interfaces `::` a été
corrigé). La CSP ajoutée est permissive.

**ERREURS POSSIBLES.** Un identifiant synthétique pourrait être rejeté pour une raison
autre qu'un contrôle d'authentification (rate limiting, WAF) ; le marqueur non reflété
pourrait être encodé côté client alors qu'il est reflété côté serveur ; les en-têtes
observés via le proxy ne sont pas ceux de l'application seule. Ces cas sont couverts par
la distinction fait / hypothèse et par la vérification des preuves brutes.

### 9. Recommandations

Non exhaustives et non érigées en constats : maintenir une CSP stricte (retirer
`unsafe-inline`/`unsafe-eval` si possible), `HttpOnly`/`Secure`/`SameSite` sur les cookies
de session, limitation des tentatives d'authentification, validation et encodage des
entrées, maintien de la liaison du dashboard à `127.0.0.1`, et conservation du proxy durci sur le port 3000.

### 10. Reproductibilité

Docker Engine 29.9.3 ; image `bkimminich/juice-shop` ; Python 3.12.10, `requests==2.31.0`
(épinglé), pandas 3.1.2, Streamlit 1.68.0. Commandes :
`docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop` puis
`python src/audit_automation.py --target http://127.0.0.1:3000` et
`python src/header_audit.py --url http://127.0.0.1:3000 --label <label> --out <fichier>`.
Versions, commandes et hachés SHA-256 consignés dans `README.md`, `results/rapport_preuve.md`
et `results/header_checks/`.

Déploiement du proxy durci (correctif) :
```powershell
docker network create p1lab
docker run -d --name juice-shop --network p1lab -p 127.0.0.1:3001:3000 bkimminich/juice-shop
docker run -d --name nginx-p1 --network p1lab -p 127.0.0.1:3000:80 `
  -v "<repo>/config/nginx-p1-proxy.conf:/etc/nginx/conf.d/default.conf:ro" nginx:alpine
```

### 11. Éthique

En Algérie, la **loi 18-07** (protection des données personnelles) et le **Code pénal**
(dispositions réprimant les atteintes aux systèmes de traitement automatisé : accès non
autorisé, corruption de données) motivent un laboratoire
strictement synthétique. Le périmètre est appliqué deux fois : contractuellement (RoE,
`docs/ROE.md`) et techniquement (`src/roe.py` refuse toute URL hors périmètre avant
l'envoi). Aucune cible réelle, aucun scan Internet, aucune donnée de production. Les trois
contrôles restent passifs ou à impact unique sur un laboratoire synthétique ; aucune
conclusion opérationnelle n'est tirée des hypothèses.

### 12. Conclusion

L'audit préparatoire atteint son objectif : un laboratoire isolé documenté, des RoE
écrites et appliquées par le code, trois contrôles réels reproductibles, des preuves
normalisées avec SHA-256, et un correctif mesuré (en-têtes de sécurité ajoutés par un
proxy durci, corps de réponse identique). Les limites restent celles d'un échantillon
passif : aucune vulnérabilité n'est prouvée, et chaque hypothèse doit être vérifiée
manuellement dans le laboratoire.

### 13. Mise à jour 30/12/2026 — quatrième contrôle et analyse conceptuelle

**FAIT OBSERVÉ.** Un quatrième contrôle `security_headers` a été ajouté à `src/checks.py`
(lecture passive de CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy et HSTS),
exécutable via `--checks health,login_probe,search_reflection,security_headers`. Il complète
l'outil `src/header_audit.py` déjà utilisé pour la comparaison avant/après proxy durci
(`results/header_checks/mitigation_before_after.md`).

**HYPOTHÈSE.** L'analyse conceptuelle documentée dans `docs/analyse_conceptuelle_injection.md` (A03 Injection,
A05 Security Misconfiguration) illustre la démarche d'audit sans exécuter aucun payload.

**LIMITE.** Aucune nouvelle campagne n'a été lancée pour ce contrôle au 30/12/2026 ; les chiffres
du §6 restent ceux de la campagne du 22/12/2026. `docs/analyse_conceptuelle_injection.md` ne constitue pas une
preuve de vulnérabilité. Démo reproductible : `DEMO.md` ; licence MIT : `LICENSE`.
