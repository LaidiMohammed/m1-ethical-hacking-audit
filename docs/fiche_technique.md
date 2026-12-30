# FICHE TECHNIQUE « PRO » — Projet 1 : Préparation d'un audit de sécurité

## 1. Identité du projet
- **Titre :** Préparation d'un audit de sécurité en laboratoire isolé (OWASP Juice Shop)
- **Matière :** Piratage éthique et défense des systèmes (Projet 1)
- **Équipe :** Laidi Mohammed (monôme, travail individuel) · **Encadrant :** équipe pédagogique M1 Sécurité Informatique, Université Oran 1 · **Promotion :** Master 1 Sécurité Informatique, Université Oran 1
- **Date :** 22/12/2026
- **Dépôt :** `m1-ethical-hacking-audit` (public) · **Dashboard :** `http://127.0.0.1:8501`

## 2. Objectif
Conformément au sujet « Préparation d'un audit de sécurité », le projet **prépare** un audit et ne l'exécute pas contre des systèmes réels :
- définir le périmètre et les **Règles d'Engagement (RoE)** ;
- déployer un **laboratoire isolé** reproductible ;
- réaliser **2 à 3 vérifications ciblées** et collecter des preuves exploitables ;
- développer un **script Python** de collecte et de normalisation (JSON/CSV stable, secrets rédigés) ;
- produire un rapport analytique de **4 à 6 pages** distinguant faits observés, hypothèses et limites.

Livrable central : un dossier d'audit préparatoire réutilisable, reproductible et sans impact hors du laboratoire local.

## 3. Contexte et problématique
Comment préparer un audit crédible et traçable sans jamais sortir du laboratoire local ? Le cadrage est à la fois éthique et légal : **loi algérienne 18-07** (protection des données personnelles) et **Code pénal** (dispositions réprimant les atteintes aux systèmes de traitement automatisé : accès non autorisé, corruption ou destruction de données). Le laboratoire n'utilise aucune donnée réelle : identifiant fabriqué `probe-user@example.invalid`, marqueur aléatoire bénin, aucune donnée de production.

## 4. Périmètre et Règles d'Engagement (RoE)
- **Cible :** `http://127.0.0.1:3000` (conteneur `juice-shop`, image `bkimminich/juice-shop`) ; la variante host-only `192.168.56.0/24` est acceptée par le garde-fou mais n'a pas été utilisée.
- **Fenêtre :** session unique du **21/12/2026, 09:49 UTC**, trois requêtes espacées de 0,5 s.
- **Outils autorisés :** `requests` (Python) et `curl` pour le contrôle de disponibilité ; aucun scanner réseau.
- **Limites :** une seule requête par contrôle, aucun test destructif, aucune charge utile active.
- **Conditions d'arrêt :** cible hors périmètre ou port ≠ 3000 → abandon (code 2) et journalisation de l'incident.
- **Garde-fou programmatique :** `src/roe.py` (`is_allowed_host()`, `validate_target()`) refuse tout hôte non-loopback, tout port autre que 3000 et tout nom DNS **avant** l'envoi de la requête.

## 5. Architecture et environnement technique
| Ressource | Rôle | Version / référence |
|---|---|---|
| OWASP Juice Shop | Cible pédagogique vulnérable par design | `bkimminich/juice-shop` (Docker, licence MIT) |
| Docker / Docker Compose | Isolation du laboratoire | conteneur lié à `127.0.0.1:3000` uniquement |
| Python | Collecte et normalisation des preuves | 3.12.10 |
| requests | Client HTTP des sondes | 2.31.0 (épinglé) |
| pandas / Streamlit | Dashboard de restitution des preuves | 3.1.2 / 1.68.0 |
| Ollama (local) | Aide au script et à l'analyse | modèles locaux, aucun envoi externe |

Justification du choix de Juice Shop : application OWASP maintenue, vulnérabilités intentionnelles documentées, licence MIT, fonctionne hors ligne après téléchargement de l'image.

## 6. Données et sources
- **Cadres de référence :** OWASP WSTG, PTES, OWASP Top 10 2021 (mapping des contrôles : `health` → A05, `login_probe` → A07, `search_reflection` → A03).
- **Preuves brutes :** `results/raw/*.json` ; **normalisées :** `results/normalized/evidence.jsonl` et `evidence.csv` ; **journal :** `results/audit.log` ; **synthèse :** `results/rapport_preuve.md`.
- **Intégrité :** digest `sha256_hex()` sur chaque corps brut ; en-têtes filtrés (`filter_headers()`) et secrets rédigés (`redact()` : e-mails, JWT, bearer/token/api_key).

## 7. Méthodologie (40 % théorie / 60 % pratique)
| Phase | Nature | Poids | Contenu |
|---|---|---:|---|
| Revue bibliographique et cadre légal | Théorie | 15 % | OWASP Top 10, RoE, éthique, loi 18-07 |
| Threat modeling et périmètre | Théorie | 15 % | Cartographie Juice Shop, hypothèses, plan de tests |
| Documentation reproductible | Théorie | 10 % | README, versions, matrice de traçabilité |
| Déploiement du lab isolé | Pratique | 20 % | `docker run` lié à 127.0.0.1, vérification d'isolement |
| 2-3 vérifications ciblées | Pratique | 25 % | 3 requêtes locales contrôlées |
| Script de collecte / normalisation | Pratique | 15 % | `src/`, JSONL/CSV, SHA-256, logs d'audit |
| **Total** | | **100 %** | **40 % théorie / 60 % pratique** |

## 8. Résultats clés (21/12/2026)
| Contrôle | Méthode | HTTP | Mesures | Observation |
|---|---|---:|---|---|
| `health` | `GET /` | 200 | 9 984 octets · 22,32 ms | marqueur Juice Shop présent, `text/html; charset=UTF-8` |
| `login_probe` | `POST /rest/user/login` | 401 | 26 octets · 66,58 ms | `Invalid email or password.`, champ token absent |
| `search_reflection` | `GET /rest/products/search?q=m1audit64d47281` | 200 | 26 963 octets · 35,73 ms | marqueur non reflété |

- 3 enregistrements normalisés ; conteneur vérifié via `docker port juice-shop` : `3000/tcp -> 127.0.0.1:3000`.
- Rapport détaillé : `docs/rapport_technique.pdf` (5 pages) ; preuve reproductible : `results/rapport_preuve.md`.

## 9. Reproductibilité et limites
**Reproductibilité :** `docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop` puis `python src/audit_automation.py --target http://127.0.0.1:3000`. Versions, commandes et hachés SHA-256 consignés dans `README.md` et `results/rapport_preuve.md`.

**Limites :** échantillon de 3 contrôles passifs seulement ; aucun test destructif, aucune validation de correctif ; le normaliseur ne collecte pas les en-têtes de sécurité (CSP, `X-Frame-Options`, attributs de cookies), leur absence ne peut donc pas être affirmée ; l'absence de réflexion ne prouve pas l'absence de vulnérabilité (application SPA).

## 10. Éthique
- **Isolement strict :** laboratoire limité à `127.0.0.1:3000` (ou réseau isolé `192.168.56.x`).
- **Aucune cible réelle :** jamais de site, d'hôte ou de service public ou tiers.
- **Données synthétiques uniquement :** identifiant `probe-user@example.invalid`, marqueur aléatoire.
- **Respect des RoE :** toute dérive hors périmètre entraîne l'arrêt immédiat et un incident dans `results/`.
- **Usage pédagogique exclusif :** aucune exploitation des vulnérabilités observées, aucune divulgation opérationnelle.
- **Traçabilité :** chaque action est journalisée et reproductible.

## 11. Contacts et liens
- Repo : https://github.com/LaidiMohammed/m1-ethical-hacking-audit (PRIVATE)
- Dashboard : http://127.0.0.1:8501
- Rapport : `docs/rapport_technique.pdf` (5 pages) · Fiche : `docs/fiche_technique.pdf`
