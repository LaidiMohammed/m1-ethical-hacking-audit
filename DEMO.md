# Démonstration — Audit de sécurité (OWASP Juice Shop)

## Déroulé recommandé (3–5 min, boucle locale uniquement)

1. **Démarrer le laboratoire isolé** :
   ```bash
   docker run -d --name juice-shop -p 127.0.0.1:3001:3000 bkimminich/juice-shop@sha256:c8288fd89be5f223479806211603c3de10c62fc650bba101772f2aef5abeef0d
   ```
   Le proxy nginx durci écoute sur `127.0.0.1:3000`.

2. **Lancer les 4 contrôles** :
   ```bash
   python src/audit_automation.py --target http://127.0.0.1:3000 \
     --checks health,login_probe,search_reflection,security_headers \
     --delay 0.5 --timeout 5
   ```

3. **Démontrer le garde-fou RoE** (doit refuser, code 2) :
   ```bash
   python src/audit_automation.py --target http://example.com
   ```

4. **Montrer le dashboard** :
   ```bash
   streamlit run dashboard/app.py --server.address 127.0.0.1
   # http://127.0.0.1:8501
   ```

## Preuves à présenter

- `results/raw/*.json` (SHA-256), `results/normalized/evidence.jsonl`, `results/audit.log`
- `results/header_checks/mitigation_before_after.md` (avant/après durcissement)
- `docs/ROE.md`, `docs/AUDIT_PLAN.md`, `docs/analyse_conceptuelle_injection.md`, `topology/network_diagram.png`

## Points à mettre en avant

- Aucune requête hors `127.0.0.1` / `192.168.56.x` ; gatekeeper programmé.
- Séparation stricte **fait observé / hypothèse / limite** ; aucune exploitation active.
