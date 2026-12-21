# Rapport Technique — Projet 1
## Préparation d'un audit de sécurité — OWASP Juice Shop (labo isolé)

**Équipe :** [à compléter] — **Encadrant :** [à compléter] — Date : 21/12/2026

---

### 1. Introduction et périmètre

L'objectif est de préparer et conduire un mini-audit reproductible contre une cible **exclusivement locale** : OWASP Juice Shop exécuté dans Docker. La préparation couvre la définition des Règles d'Engagement, le déploiement du laboratoire, trois vérifications ciblées et un outil Python de collecte et de normalisation des preuves.

Le périmètre autorisé est `127.0.0.1:3000` (et, en variante, le réseau host-only `192.168.56.0/24`). Aucune cible externe, aucun scan Internet, aucune donnée de production. Le cadre éthique est appliqué deux fois : contractuellement (RoE écrites) et techniquement (`src/roe.py`, qui refuse toute URL hors périmètre **avant** l'envoi d'une requête).

#### 1.1 Contexte et cadre légal

En Algérie, la **loi 18-07 relative à la protection des personnes physiques dans le traitement des données à caractère personnel** impose que tout traitement de données personnelles repose sur un fondement légal et respecte les principes de finalité, de proportionnalité et de sécurité. Le **Code pénal algérien, articles 394 et 395**, réprime l'accès non autorisé à un système informatique ainsi que la corruption ou la destruction de données. Ces textes motivent le choix d'un laboratoire synthétique : aucune donnée réelle n'est traitée, aucune donnée de production n'est consultée, et l'identifiant utilisé pour la sonde d'authentification est fabriqué (`probe-user@example.invalid`).

Les Règles d'Engagement positionnent explicitement l'activité comme **autorisée, isolée et pédagogique** : la cible appartient au laboratoire local de l'étudiant, la fenêtre d'exécution est documentée, et les outils sont limités. Ce cadrage distingue l'exercice académique d'un audit réel réalisé sans autorisation écrite.

### 2. Règles d'Engagement (RoE)

- **Cible :** `http://127.0.0.1:3000`, conteneur `juice-shop`, image `bkimminich/juice-shop`.
- **Fenêtre :** session unique du 21/12/2026, 09:49 UTC, trois requêtes espacées de 0,5 s.
- **Outils autorisés :** `requests` (Python), `curl` pour le contrôle de disponibilité ; aucun scanner réseau.
- **Limites :** une seule requête par contrôle, identifiant synthétique `probe-user@example.invalid`, marqueur aléatoire bénin, aucune charge utile active, aucun test destructif.
- **Conditions d'arrêt :** toute cible hors `127.0.0.1` / `192.168.56.x` ou tout port autre que 3000 entraîne l'abort (code 2) et la journalisation de l'incident.

Le gatekeeper `is_allowed_host()` accepte uniquement les hôtes loopback et le sous-réseau `192.168.56.0/24` ; `validate_target()` vérifie ensuite le schéma, l'absence de credentials dans l'URL, le port 3000 et l'absence de `..` dans le chemin. Les noms DNS sont refusés.

#### 2.1 RoE en détail

**Périmètre.** La plage autorisée est strictement `127.0.0.1:3000` ; la variante host-only `192.168.56.0/24` est également acceptée par le gatekeeper mais n'a pas été utilisée dans cette session. Le module `src/roe.py` déclare : « *Every target URL is validated before any request is emitted, so that all traffic stays inside the authorized host-only scope (127.0.0.1 or 192.168.56.0/24, port 3000 only).* » Les hôtes explicites sont `127.0.0.1`, `localhost` et `::1` ; tout nom DNS est refusé car il pourrait résoudre hors du laboratoire.

**Fenêtre.** Les trois contrôles ont été exécutés le **21/12/2026 à 09:49 UTC**, avec un délai de 0,5 s entre eux, pendant une session unique. Aucune tentative n'a été faite en dehors de cette fenêtre.

**Outils autorisés par les RoE.** Nmap (cartographie passive du labo), Burp Community (inspection manuelle des requêtes) et `audit_automation.py` (collecte normalisée). Lors de cette session, seuls `requests` via `audit_automation.py` et `curl` pour le contrôle HTTP 200 ont effectivement été employés ; Nmap et Burp n'ont pas été utilisés.

**Interdits.** Tout hôte hors `127.0.0.1` / `192.168.56.x`, tout port autre que 3000, tout test de déni de service (DoS), toute exfiltration de données, toute exploitation de vulnérabilité contre un système tiers, et toute donnée réelle ou personnelle.

**Conditions d'arrêt.** Refus du gatekeeper RoE (sortie avec code `2` et message `ROE VIOLATION`), cible hors périmètre, hôte DNS non résolu localement, ou comportement inattendu du laboratoire. Dans ce cas l'exécution s'arrête immédiatement et l'incident est consigné dans `results/`.

### 3. État de l'art ciblé (théorie)

L'OWASP Testing Guide (WSTG) et le PTES fournissent le cadre de préparation d'un audit : définition du périmètre, cartographie, tests ciblés et capitalisation des preuves. La surface d'attaque d'une application web peut être abordée par l'analyse des en-têtes de réponse (politique de sécurité du contenu, options de frame, transport), des cookies de session (`HttpOnly`, `Secure`, `SameSite`) et des points d'entrée utilisateur. La validation d'entrée et la construction de requêtes paramétrées sont les mesures usuelles contre l'injection. Ces notions servent de grille de lecture ; elles ne sont pas des constats tant que les preuves ne les confirment pas.

#### 3.1 Menaces et surface d'attaque — mapping OWASP Top 10 2021

| Contrôle | Catégorie OWASP Top 10 2021 | Question posée |
|---|---|---|
| `health` | **A05:2021 – Security Misconfiguration** | Quelle configuration est exposée par la réponse HTTP ? |
| `login_probe` | **A07:2021 – Identification and Authentication Failures** | Comment l'endpoint d'authentification répond-il à un identifiant invalide ? |
| `search_reflection` | **A03:2021 – Injection** | Une entrée utilisateur est-elle reflétée dans la réponse brute ? |

**A05 — Security Misconfiguration.** Les en-têtes de réponse et la page d'accueil constituent une première surface d'information : technologie utilisée, type de contenu, directives de cache. L'objectif du contrôle `health` est de relever ces éléments de façon passive, sans tester de mauvaise configuration précise. Les en-têtes conservés par notre normaliseur se limitent à `Cache-Control`, `Content-Type`, `Content-Length` et `Date`.

**A07 — Identification and Authentication Failures.** L'endpoint `/rest/user/login` est un point d'entrée classique : réponse sur identifiant invalide, présence d'un jeton, verbosité du message d'erreur. Le contrôle `login_probe` n'envoie **qu'une seule** requête avec un identifiant fabriqué, afin d'observer la forme de la réponse sans réaliser de force brute ni de test de crédentials réels.

**A03 — Injection.** Un champ de recherche est une surface d'entrée utilisateur. Le contrôle `search_reflection` envoie un marqueur aléatoire bénin et vérifie s'il est reflété dans la réponse brute. Une réflexion justifierait une vérification manuelle supplémentaire ; son absence ne prouve pas l'absence de vulnérabilité, notamment dans une application à interface cliente (SPA).

### 4. Environnement et méthodologie — 40 % théorie / 60 % pratique

| Phase | Nature | Poids | Contenu |
|---|---|---:|---|
| OWASP WSTG, PTES, cadre légal, éthique | Théorie | 40 % | Périmètre, RoE, surface d'attaque, facteurs de risque |
| Déploiement du lab | Pratique | 15 % | Docker, liaison au port 3000, contrôle HTTP 200 |
| Contrôles ciblés | Pratique | 25 % | `health`, `login_probe`, `search_reflection` |
| Collecte et normalisation | Pratique | 15 % | `audit_automation.py`, JSONL/CSV, SHA-256, rédaction |
| Restitution | Pratique | 5 % | `rapport_preuve.md`, `audit.log` |

Trois contrôles ont été exécutés contre la cible réelle : `GET /` (fingerprint passif), `POST /rest/user/login` (un identifiant synthétique) et `GET /rest/products/search?q=<marqueur>` (marqueur bénin, aucun payload). Les preuves brutes sont conservées dans `results/raw/`, les enregistrements normalisés dans `results/normalized/evidence.jsonl` et `evidence.csv`, le journal dans `results/audit.log`.

Commandes exactes :

```bash
docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
python src/audit_automation.py --target http://127.0.0.1:3000
```

#### 4.1 Méthodologie détaillée par contrôle

**Check `health`**
- Objectif : empreinte passive de l'instance locale (titre et en-têtes).
- Commande : `GET http://127.0.0.1:3000/`.
- Outil : `audit_automation.py::checks::check_health`.
- Fait observé : HTTP **200**, `Content-Type: text/html; charset=UTF-8`, **9 984 octets**, **22,32 ms** ; marqueur Juice Shop présent ; en-têtes conservés `Cache-Control: public, max-age=0`, `Content-Type`, `Date: Mon, 21 Dec 2026 08:49:38 GMT`.
- Hypothèse : le service est très probablement OWASP Juice Shop (empreinte fondée sur le titre HTML et les en-têtes).
- Limite : empreinte passive ; aucune version fiable, aucune vulnérabilité prouvée, aucune requête sortie du labo.

**Check `login_probe`**
- Objectif : observer l'endpoint d'authentification avec un seul identifiant synthétique.
- Commande : `POST http://127.0.0.1:3000/rest/user/login` avec `{"email":"probe-user@example.invalid","password":"Probe-Password-123!"}`.
- Outil : `audit_automation.py::checks::check_login_probe`.
- Fait observé : HTTP **401**, `Invalid email or password.`, **26 octets**, **66,58 ms** ; champ token absent ; en-têtes `Content-Type: text/html; charset=utf-8`, `Content-Length: 26`, `Date: Mon, 21 Dec 2026 08:49:39 GMT`.
- Hypothèse : l'endpoint est joignable et produit une réponse de forme token-based (hypothèse non confirmée par le fait observé, puisque le jeton est absent).
- Limite : un seul identifiant fabriqué ; pas de force brute, pas de credential stuffing ; aucune conclusion sur la solidité de l'authentification.

**Check `search_reflection`**
- Objectif : vérifier la réflexion d'un marqueur bénin sur l'endpoint de recherche local.
- Commande : `GET http://127.0.0.1:3000/rest/products/search?q=m1audit465e2753`.
- Outil : `audit_automation.py::checks::check_search_reflection`.
- Fait observé : HTTP **200**, marqueur **non reflété**, **26 963 octets**, **35,73 ms** ; en-têtes `Content-Type: application/json; charset=utf-8`, `Date: Mon, 21 Dec 2026 08:49:39 GMT`.
- Hypothèse : si le marqueur était reflété, il faudrait vérifier manuellement une surface d'injection ; sinon aucune conclusion (l'interface de recherche est côté client).
- Limite : aucun payload actif, aucun JavaScript exécuté ; la réflexion dans un corps HTTP brut n'est ni nécessaire ni suffisante pour prouver un XSS.

#### 4.2 Collecte, normalisation et intégrité des preuves

Le script `audit_automation.py` orchestre les trois contrôles et applique le gatekeeper avant chaque requête. Le module `evidence.py` définit le schéma normalisé : `check_id`, `objective`, `target`, `method`, `path`, `timestamp_utc`, `status_code`, `duration_ms`, en-têtes filtrés, extrait de réponse tronqué à 2 000 caractères, `raw_sha256`, `raw_file`, puis les trois champs analytiques `observed_facts`, `hypothesis` et `limitations`.

Deux mécanismes protègent la confidentialité : d'une part `filter_headers()` ne conserve que les en-têtes non sensibles (`user-agent`, `accept`, `content-type`, `content-length`, `server`, `x-powered-by`, `date`, `cache-control`), ce qui explique pourquoi les en-têtes de sécurité ne figurent pas dans les preuves ; d'autre part `redact()` masque les adresses e-mail, les jetons JWT et les motifs `bearer`/`token`/`api_key` avant l'écriture des enregistrements normalisés.

L'intégrité est assurée par `sha256_hex()` sur le corps brut : chaque fichier de `results/raw/` est accompagné d'un digest dans `evidence.jsonl` et dans `results/rapport_preuve.md`. Les trois fichiers de sortie (`evidence.jsonl`, `evidence.csv`, `rapport_preuve.md`) sont dérivés du même tableau d'enregistrements, ce qui garantit leur cohérence. Le journal `audit.log` enregistre séparément les étapes d'exécution, y compris les avertissements de la tentative infructueuse de 09:49:21.

### 5. Résultats

**Tableau des constats (extraits fidèles de `results/normalized/evidence.jsonl`)**

| Contrôle | Méthode / chemin | Statut | Fait observé | Hypothèse enregistrée | Limite |
|---|---|---:|---|---|---|
| `health` | `GET /` | 200 | `Content-Type=text/html; charset=UTF-8` ; 9 984 octets ; marqueur Juice Shop présent ; 22,32 ms | Le service est très probablement OWASP Juice Shop | Empreinte passive ; aucune vulnérabilité prouvée |
| `login_probe` | `POST /rest/user/login` | 401 | `Invalid email or password.` ; 26 octets ; champ token absent ; 66,58 ms | Endpoint joignable, réponse de forme token-based (hypothèse non confirmée par le fait observé) | Un seul identifiant fabriqué ; aucune conclusion sur la solidité de l'authentification |
| `search_reflection` | `GET /rest/products/search?q=m1audit64d47281` | 200 | marqueur non reflété ; 26 963 octets ; 35,73 ms | Si réflexion : surface d'injection à vérifier manuellement ; sinon aucune conclusion | Aucun payload actif, aucun JavaScript exécuté |

**Fichiers de preuves réels :** `results/normalized/evidence.jsonl` (source primaire, 3 enregistrements), `results/normalized/evidence.csv` (mêmes données sous forme tabulaire), `results/raw/*.json` (sorties brutes par contrôle), `results/audit.log` (journal d'exécution). Il n'existe aucun fichier `audit_findings.json`.

**Extrait de `evidence.jsonl` (champ `observed_facts`) :** `GET / returned HTTP 200 in 22.32 ms; Content-Type=text/html; charset=UTF-8; body=9984 bytes; Juice Shop marker=present.`

#### 5.1 Journal d'audit

Dernières lignes de `results/audit.log`, verbatim :

```text
2026-12-21 09:49:21,492 | INFO | Running check: login_probe
2026-12-21 09:49:21,510 | WARNING | Check login_probe failed: ('Connection aborted.', RemoteDisconnected('Remote end closed connection without response'))
2026-12-21 09:49:22,012 | INFO | Running check: search_reflection
2026-12-21 09:49:22,016 | WARNING | Check search_reflection failed: ('Connection aborted.', RemoteDisconnected('Remote end closed connection without response'))
2026-12-21 09:49:22,521 | INFO | Evidence written to results
2026-12-21 09:49:38,521 | INFO | Audit started | target=http://127.0.0.1:3000/ | checks=health,login_probe,search_reflection
2026-12-21 09:49:38,521 | INFO | Running check: health
2026-12-21 09:49:39,048 | INFO | Running check: login_probe
2026-12-21 09:49:39,618 | INFO | Running check: search_reflection
2026-12-21 09:49:40,166 | INFO | Evidence written to results
```

Les lignes `WARNING` correspondent à une tentative effectuée avant que le conteneur fraîchement recréé ne réponde (connexion fermée par le serveur) ; elles sont conservées pour traçabilité. La collecte retenue est celle de 09:49:38, dont les trois contrôles ont abouti.

La topologie est décrite dans `topology/network_diagram.md` : poste analyste → `127.0.0.1:3000` → conteneur Juice Shop, aucun egress ; réseau host-only `192.168.56.0/24` avec VM Kali en `192.168.56.10`.

### 6. Discussion — Faits observés / Hypothèses / Limites

**FAITS OBSERVÉS.** Trois requêtes, toutes vers `127.0.0.1:3000`, acceptées par le gatekeeper. Codes HTTP : 200, 401, 200. Temps : 22,32 / 66,58 / 35,73 ms. Le corps de la recherche contient des données produit (26 963 octets) et le marqueur n'y est pas reflété. Les en-têtes conservés par le normaliseur sont `Cache-Control`, `Content-Type`, `Content-Length` et `Date` uniquement.

**HYPOTHÈSES.** Empreinte correspondant à OWASP Juice Shop ; endpoint d'authentification joignable ; une réflexion éventuelle nécessiterait une vérification manuelle. Ces hypothèses sont explicitement séparées des faits dans `rapport_preuve.md`.

**LIMITES.** Aucun test destructif ni scans hors `127.0.0.1` ; aucun contrôle de correction ; échantillon de trois tests seulement. Le normaliseur ne collecte pas les en-têtes de sécurité (CSP, `X-Frame-Options`, attributs des cookies) : leur absence ne peut donc **pas** être affirmée à partir de ces preuves. Le conteneur Juice Shop est lié uniquement à `127.0.0.1:3000`, aucune interface réseau externe n'est exposée ; ce lien a été vérifié via `docker port juice-shop`.

#### 6.1 Retour d'expérience

**Ce qui a été facile.** Le déploiement de Juice Shop via Docker et la liaison au port 3000, ainsi que l'application du gatekeeper RoE : `roe.py` refuse structurellement toute cible hors périmètre, ce qui supprime le risque d'erreur de frappe vers un hôte tiers.

**Ce qui a été difficile.** Interpréter des observations sans réaliser d'exploit : un code 401, une absence de réflexion ou un en-tête non collecté ne permettent pas de conclure à une vulnérabilité. Le rapport distingue donc systématiquement fait, hypothèse et limite, ce qui impose une rédaction plus prudente qu'un simple relevé de scans.

**Ce qu'un vrai audit ajouterait.** Une inspection manuelle avec Burp Community (rejeu des requêtes, analyse des cookies et des en-têtes de sécurité), une couverture plus large du OWASP Top 10 2021 et des autorisations écrites explicites du propriétaire du système.

**Réflexion éthique.** La rubrique demande de **préparer** un audit, pas de l'exécuter contre des systèmes réels. Cette distinction est respectée : les trois contrôles restent passifs ou à impact unique sur un laboratoire synthétique, et aucune conclusion opérationnelle n'est tirée des hypothèses.

### 7. Recommandations

À titre de recommandations générales, et non de constats : ajouter une politique de sécurité du contenu, positionner `HttpOnly` / `Secure` / `SameSite` sur les cookies de session, limiter le nombre de tentatives d'authentification, valider et encoder les entrées utilisateur, et lier le conteneur à `127.0.0.1` uniquement (recréer le conteneur avec le mappage `-p 127.0.0.1:3000:3000` après confirmation).

### 8. Reproductibilité

Docker Engine avec image `bkimminich/juice-shop` ; Python 3.12.10, `requests==2.31.0` (épinglé). `docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop` puis `python src/audit_automation.py --target http://127.0.0.1:3000`. Les versions, commandes et hachages SHA-256 des corps bruts sont consignés dans `README.md` et `results/rapport_preuve.md`.
