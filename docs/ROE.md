# Règles d'Engagement (RoE) — Audit OWASP Juice Shop

Projet 1 · M1 Cybersécurité · Fenêtre d'audit : 22/12/2026 · Étudiant : Laidi Mohammed (monôme, travail individuel, sans binôme) · Encadrant : équipe pédagogique M1 Sécurité Informatique, Université Oran 1

## 1. Contexte et autorisation
L'audit est mené dans un **laboratoire local isolé**, sur une cible vulnérable par design
(OWASP Juice Shop) déployée par l'étudiant sur sa propre machine. Aucune autorisation
externe n'est nécessaire : le système appartient au laboratoire. L'activité est
pédagogique ; elle n'est ni un test d'intrusion réel ni une recherche de vulnérabilité
sur un système tiers.

## 2. Actifs concernés (état réel du laboratoire au 22/12/2026)
| Actif | Adresse | Rôle |
|---|---|---|
| Proxy inverse nginx (`nginx-p1`, nginx:alpine) | `127.0.0.1:3000` | point d'entrée audité (en-têtes de sécurité) |
| Application Juice Shop (`juice-shop`, bkimminich/juice-shop) | `127.0.0.1:3001` (port conteneur 3000) | cible applicative |
| Dashboard Streamlit (`dashboard/app.py`) | `127.0.0.1:8501` (boucle locale uniquement) | restitution des preuves |
| Réseau Docker `p1lab` | interne | communication proxy → application |

Aucun autre actif n'entre dans le périmètre. Le réseau `192.168.56.0/24` est accepté par
le garde-fou mais **n'est pas utilisé** dans cette session.

**Décision Q5 (23/12/2026) : conserver `192.168.56.0/24`.** Ce sous-réseau fait partie du
périmètre documenté du projet : `AGENTS.md` impose « only 127.0.0.1 or 192.168.56.x » et
`topology/network_diagram.md` décrit le réseau host-only VirtualBox (VM Kali analyste en
`192.168.56.10`). Le laboratoire construit pour cette session n'utilise que `127.0.0.1` :
le sous-réseau est donc accepté par le garde-fou pour la variante VM documentée, sans avoir
généré aucun trafic. Comportement verrouillé par `tests/test_roe.py`
(`test_host_only_subnet_allowed_q5`).

## 3. Opérations autorisées
- `GET /` (empreinte passive des en-têtes).
- `POST /rest/user/login` avec un identifiant **synthétique fictif** (`probe-user@example.invalid`,
  mot de passe fictif `Probe-Password-123!` déclaré dans `src/checks.py` comme constante
  `SYNTHETIC_PASSWORD` ; aucune donnée réelle ni aucun compte existant).
- `GET /rest/products/search?q=<marqueur bénin>` (marqueur aléatoire, aucun payload).
- Lecture des en-têtes de réponse et collecte de preuves (JSONL/CSV, SHA-256).
- `docker ps`, `docker port`, `docker inspect`, `Get-NetTCPConnection` (inventaire défensif).
- Exécution des scripts de `src/` écrits pour l'audit.

## 4. Opérations exclues
- Tout hôte, domaine ou IP hors `127.0.0.1` (aucune adresse publique).
- Tout port autre que 3000/3001/8501.
- Noms DNS (refusés : ils pourraient résoudre hors du laboratoire).
- Force brute, fuzzing de mots de passe, tests de déni de service, upload, exploitation,
  modification de l'application ou de ses données.
- Toute donnée réelle ou personnelle.

## 5. Outils autorisés
`requests` (Python), `curl`, scripts `src/audit_automation.py`, `src/header_audit.py`,
dashboard Streamlit (lecture seule), CLI Docker en lecture. Aucun scanner réseau.

## 6. Limites de charge
- Une requête par endpoint et par exécution, espacées de 0,5 s.
- Maximum 4 contrôles applicatifs par exécution (`health`, `login_probe`,
  `search_reflection`, `security_headers`), aucun test concurrent.
- Aucune charge utile active, aucun envoi massif.

## 7. Précautions de sauvegarde
L'application est stateless et les données sont synthétiques : aucune donnée utilisateur
à sauvegarder. Les preuves sont **append-only** (jamais modifiées après écriture) et le
dépôt git est commité avant chaque campagne. En cas d'incident : arrêt immédiat, pas de
suppression de preuve.

## 8. Conditions d'arrêt
- URL hors périmètre → le garde-fou `src/roe.py` refuse la requête (code de sortie 2).
- Comportement inattendu de la cible, erreur 5xx répétée, ou incident sur l'hôte → arrêt
  et consignation dans `results/audit.log`.

## 9. Conservation des preuves
Preuves brutes (`results/raw/`), normalisées (`results/normalized/evidence.jsonl` et
`.csv`), en-têtes (`results/header_checks/`) et journal (`results/audit.log`) conservés
dans le dépôt Git public, avec digests SHA-256, sans limite de durée prévue.

## 10. Déclaration
Tous les tests actifs ont été limités au laboratoire local (aucune adresse publique).
Toute violation du périmètre entraîne l'arrêt de l'audit et documente l'incident.
