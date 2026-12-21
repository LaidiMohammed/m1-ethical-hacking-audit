# Schéma de topologie — laboratoire isolé (texte)

```text
                    ┌──────────────────────────────────────────┐
                    │  HÔTE (HP EliteBook, 127.0.0.1)          │
                    │                                          │
  Analyste ────────▶│  python src/audit_automation.py           │
  (ce poste)        │        │ HTTP local uniquement            │
                    │        ▼                                  │
                    │  127.0.0.1:3000  ──▶ conteneur Docker    │
                    │                      juice-shop (lab)     │
                    └──────────────────────────────────────────┘
                                  │
                                  ✗ AUCUN EGRESS INTERNET
                                  ✗ AUCUNE CIBLE TIERCE

  Réseau host-only (VirtualBox) : 192.168.56.0/24
    ├─ 192.168.56.10 : VM Kali Linux (analyste) — autorisée
    └─ 192.168.56.1  : hôte — autorisé

  Règle RoE (src/roe.py) : seuls 127.0.0.1 / localhost / ::1 et
  192.168.56.0/24 sur le port 3000 sont acceptés. Toute autre
  adresse, port ou nom DNS est refusé avant toute requête.
```

## Légende
- Traits pleins : flux autorisé.
- `✗` : flux interdit (aucune exception, aucun contournement).
- Le conteneur est lié à l'interface loopback : il n'est pas exposé sur le réseau.
