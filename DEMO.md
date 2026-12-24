# Démo 5 minutes — P1 (audit OWASP Juice Shop)

Prérequis : Docker démarré, dashboards lancés (`relaunch_dashboards.ps1`).

## 1. État du laboratoire (1 min)
**À exécuter**
```powershell
docker ps --format "{{.Names}} {{.Status}} {{.Ports}}"
docker port juice-shop
Get-NetTCPConnection -LocalPort 3000,3001,8501 -State Listen | Select-Object LocalAddress,LocalPort
```
**Attendu** : `juice-shop` Up `127.0.0.1:3001->3000/tcp`, `nginx-p1` Up `127.0.0.1:3000->80/tcp`, ports 3000/3001 en écoute, 8501 en écoute sur `127.0.0.1` uniquement.
**Plan B** : montrer `docs/ROE.md` et la section « Environnement » du rapport.

## 2. Dashboard (1 min)
**À faire** : ouvrir http://127.0.0.1:8501
**Attendu** : bandeau rouge « LAB HOST-ONLY – 127.0.0.1:3000 – RoE enforced », tableau des constats (check, http_code, durée, octets, hypothèse, limite), topologie en bas de page.
**Plan B** : `Get-Content results\normalized\evidence.jsonl`.

## 3. Preuves (1 min)
**À exécuter**
```powershell
Get-Content results\normalized\evidence.jsonl
Get-ChildItem results\header_checks
```
**Attendu** : 3 enregistrements normalisés (status 200/401/200, `raw_sha256`), 3 fichiers d'en-têtes (before, after, synthèse).
**Plan B** : montrer `results\raw\*.json`.

## 4. Changement correctif avant/après (1 min)
**À faire** : ouvrir `results\header_checks\mitigation_before_after.md`
**Attendu** : avant = CSP et Referrer-Policy absents ; après = présents, `Server: nginx` sans version, même SHA-256 du corps (proxy transparent).
**Plan B** : relire les deux JSON : `Select-String -Path results\header_checks\*.json -Pattern missing_expected -Context 0,4`.

## 5. Rapport et dépôt (1 min)
**À faire** : ouvrir `docs\rapport_technique.pdf` (5 pages, dont la page de garde) puis https://github.com/LaidiMohammed/m1-ethical-hacking-audit (privé).
**Attendu** : rapport complet (Problématique → Éthique) et dépôt privé propre.
**Plan B** : `docs\rapport_technique.md` et `git log --oneline -3`.
