# Analyse conceptuelle (sans exécution) — OWASP Juice Shop

> **Périmètre :** document théorique rédigé à partir d'observations passives faites dans le
> laboratoire isolé (`127.0.0.1:3000` → `127.0.0.1:3001`). **Aucun exploit n'a été exécuté**,
> aucune donnée réelle n'est utilisée, aucun hôte hors boucle locale n'est contacté.

## 1. Faits observés (preuves dans `results/`)

| Observation | Source |
|---|---|
| `GET /` → 200, marqueur Juice Shop présent, 9 984 octets | `results/normalized/evidence.jsonl` |
| `POST /rest/user/login` (identifiant synthétique) → 401 `Invalid email or password.`, aucun token | idem |
| `GET /rest/products/search?q=<marqueur-bénin>` → 200, marqueur non reflété dans la réponse brute | idem |
| En-têtes de sécurité avant/après durcissement nginx | `results/header_checks/mitigation_before_after.md` |

## 2. Hypothèse conceptuelle : A03:2021 – Injection (XSS)

**Principe (théorie).** Une application Angular/SPA comme Juice Shop rend les résultats de
`/rest/products/search` côté client. Si un champ de produit ou un paramètre de recherche était
interpolé sans échappement dans le DOM, un payload non exécuté ici pourrait déclencher une
exécution de script dans le navigateur de la victime.

**Pourquoi nous ne l'avons pas exécuté.** Le RoE (`docs/ROE.md`) exclut explicitement tout
payload actif et toute exploitation. De plus, le marqueur bénin n'étant **pas reflété** dans la
réponse HTTP brute, cette piste reste une **hypothèse non confirmée** : elle illustre la
méthodologie d'analyse sans constituer un constat de vulnérabilité.

**Vérification manuelle future (dans le labo uniquement).** Inspecter le composant Angular de
recherche, vérifier l'usage de `innerHTML` vs interpolation sécurisée, et contrôler la
configuration CSP du proxy durci.

## 3. Hypothèse conceptuelle : A05:2021 – Security Misconfiguration

**Principe (théorie).** Une absence de `Content-Security-Policy`, `X-Frame-Options` ou
`Strict-Transport-Security` augmente la surface d'impact en cas de faille d'injection ou de
clickjacking. Le proxy nginx ajouté en `127.0.0.1:3000` démontre précisément ce genre de
correction défensive, avec preuve avant/après (`results/header_checks/`).

## 4. Limites

- Aucune exploitation active ; aucune preuve de XSS, IDOR ou contournement d'authentification.
- Le rapport distingue volontairement **fait observé / hypothèse / limite** : une hypothèse
  conceptuelle ne doit jamais être présentée comme une vulnérabilité confirmée.
- Cible pédagogique (Juice Shop) : non représentative d'une application de production.
