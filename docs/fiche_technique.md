# FICHE TECHNIQUE — Projet 1 : Préparation d'un audit de sécurité

## 1. Titre et Équipe
**Titre :** Préparation d'un audit de sécurité — laboratoire isolé OWASP Juice Shop
**Matière :** M1 Cybersécurité — Projet 1
**Équipe :** [Nom du binôme / groupe — à compléter]
**Encadrant :** [À compléter] — **Date :** 18/12/2026

## 2. Objectif
Conformément au sujet officiel « Préparation d'un audit de sécurité », l'objectif
est de **préparer** un audit et non de l'exécuter contre des systèmes réels :
- Définir le périmètre et les **Règles d'Engagement (RoE)** : cible, fenêtre,
  outils autorisés, limites, conditions d'arrêt.
- Déployer un **laboratoire isolé** reproductible (OWASP Juice Shop via Docker).
- Réaliser **2 à 3 vérifications ciblées** (fingerprint passif, sonde
  d'authentification avec identifiant synthétique, réflexion de paramètre) et
  collecter des preuves exploitables.
- Développer un **script Python d'automatisation** de la collecte et de la
  normalisation des preuves (format JSON/CSV stable, rédaction des secrets).
- Produire un rapport analytique de **4 à 6 pages** distinguant faits observés,
  hypothèses et limites.

Livrable central : un dossier d'audit préparatoire réutilisable, reproductible
et dénué de tout impact hors du laboratoire local.

## 3. Environnement et Ressources
| Ressource | Rôle | Version / Référence | Licence / Justification |
|---|---|---|---|
| OWASP Juice Shop | Application cible vulnérable par design | `bkimminich/juice-shop` (tag épinglé), https://github.com/juice-shop/juice-shop | **Licence MIT** (© 2014-2026 B. Kimminich & contributeurs). Couvre OWASP Top 10, cible légale et pédagogique, aucun tiers impacté. |
| Docker / Docker Compose | Isolation du laboratoire | Docker Engine 24+, Docker Desktop | Conteneur lié à `127.0.0.1:3000` uniquement → aucun accès réseau externe. |
| Python | Collecte / normalisation des preuves | 3.12.10 testé (≥ 3.10) | Standard library + `requests>=2.31,<3` ; open source. |
| FastAPI / Next.js | Visualiseur local des preuves (optionnel) | versions pinées dans requirements | Open source ; usage local uniquement. |
| Ollama (qwen2.5-coder:7b, deepseek-r1:8b) | Aide au script et à l'analyse | modèles locaux | Exécution 100 % locale, aucun envoi de données à un service tiers. |

**Justification du choix de Juice Shop :** application open source maintenue par
l'OWASP, vulnérabilités intentionnelles documentées, licence MIT compatible avec
un usage académique, et fonctionnement hors ligne après téléchargement de l'image.
Elle permet d'illustrer le OWASP Top 10 sans jamais cibler un système réel.

> Note de reproductibilité : toutes les versions, tags Docker, commandes et
> résultats sont consignés dans `README.md` à la racine du dépôt.

## 4. Méthodologie (40 % théorie / 60 % pratique)
| Phase | Nature | Poids | Activités | Livrable intermédiaire |
|---|---|---|---|---|
| Revue bibliographique & cadre légal | Théorie | 15 % | OWASP Top 10, RoE, éthique, cadre légal | Synthèse théorique |
| Threat modeling & définition du périmètre | Théorie | 15 % | Cartographie Juice Shop, hypothèses de vulnérabilités, plan de tests | Schéma `topology/` + RoE |
| Documentation reproductible | Théorie | 10 % | README, versions, commandes, matrice de traçabilité | README.md |
| Déploiement du lab isolé | Pratique | 20 % | `docker run` lié à 127.0.0.1, vérification d'isolement | Conteneur actif + capture |
| 2–3 vérifications ciblées | Pratique | 25 % | 3 requêtes locales contrôlées, relevé de preuves | Preuves brutes `results/` |
| Script de collecte / normalisation | Pratique | 15 % | Python : collecte, normalisation JSON/CSV, logs d'audit | Script `src/` + sorties normalisées |
| **Total** | | **100 %** | **40 % théorie / 60 % pratique** | |

**Rigueur scientifique :** dans le rapport, chaque résultat est classé en
- **Fait observé** : ce qui a été relevé concrètement (code HTTP, charge utile,
  timestamp, sortie exacte) ;
- **Hypothèse** : interprétation possible (ex. « surface de réflexion à vérifier ») ;
- **Limite** : ce que le test ne prouve pas (portée limitée, faux positifs,
  absence de test sur systèmes réels).

Le garde-fou programmatique `src/roe.py` refuse toute cible hors de
`127.0.0.1` / `192.168.56.x` sur le port 3000 et interrompt l'exécution.

## 5. Livrables Attendus (checklist conforme au PDF)
- [x] Laboratoire isolé déployé et documenté (Docker, liaison `127.0.0.1`).
- [x] Rules of Engagement (RoE) écrites et appliquées par `src/roe.py`.
- [x] 3 vérifications ciblées documentées (objectif, commande, fait observé).
- [x] Script Python de collecte et de normalisation des preuves (`src/`).
- [x] Preuves brutes et normalisées générées dans `results/`.
- [ ] Schéma de topologie du lab dans `topology/`.
- [ ] Rapport de **4 à 6 pages** (faits / hypothèses / limites).
- [x] `README.md` reproductible (versions, commandes, ordre d'exécution).
- [x] `AGENTS.md` et `fiche_technique.md` présents dans le dépôt.

## 6. Consignes Éthiques Impératives
- **Isolement strict :** le laboratoire écoute sur `127.0.0.1:3000` uniquement
  (ou réseau `192.168.56.x` isolé). Aucune scan hors de ce périmètre.
- **Aucune cible réelle :** ne jamais tester un site, un hôte ou un service public
  ou tiers, même avec autorisation supposée.
- **Données synthétiques uniquement :** identifiant `probe-user@example.invalid`
  et marqueur aléatoire ; aucune donnée de production ou information personnelle.
- **Respect des RoE :** toute dérive hors périmètre entraîne l'arrêt immédiat des
  tests et est consignée comme incident dans `results/`.
- **Usage pédagogique exclusif :** les vulnérabilités observées ne sont jamais
  exploitées contre des systèmes tiers ni divulguées comme exploit opérationnel.
- **Traçabilité :** chaque action est journalisée et reproductible via le README.

## 7. Résultats mesurés (21/12/2026)
- Collecte réelle : 3 requêtes vers `127.0.0.1:3000`, toutes acceptées par le gatekeeper RoE.
- `health` : HTTP 200, `text/html; charset=UTF-8`, 9 984 octets, 22,32 ms, marqueur Juice Shop présent.
- `login_probe` : HTTP 401, `Invalid email or password.`, 26 octets, 66,58 ms, token absent.
- `search_reflection` : HTTP 200, marqueur `m1audit64d47281` non reflété, 26 963 octets, 35,73 ms.
- Preuves : `results/raw/`, `results/normalized/evidence.jsonl` (3 enregistrements), `results/normalized/evidence.csv`, `results/audit.log`, `results/rapport_preuve.md`.
- Conteneur lié à `127.0.0.1:3000` (host-only), vérifié via `docker port juice-shop` : `3000/tcp -> 127.0.0.1:3000`.
- Rapport détaillé : `docs/rapport_technique.md`.
