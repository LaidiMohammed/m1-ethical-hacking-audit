# Comparaison des environnements de laboratoire envisageables

Objectif : justifier le choix de la cible du laboratoire P1. Faits vérifiés le 22/12/2026
(licences : page GitHub ou fichier de licence des dépôts officiels).

| Critère | OWASP Juice Shop (retenu) | DVWA | WebGoat |
|---|---|---|---|
| Installation | `docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop` (image officielle unique) | `docker compose up -d` depuis le dépôt (compose.yml fourni) → `http://localhost:4280` | `docker run -p 127.0.0.1:8080:8080 -p 127.0.0.1:9090:9090 webgoat/webgoat` |
| Technologies | Application web pédagogique OWASP, interface cliente SPA (cf. `docs/rapport_technique.md`) | PHP / MariaDB (README DVWA) | Java / Spring Boot (README WebGoat) |
| Documentation | Documentation officielle OWASP Juice Shop (site du projet OWASP) | https://github.com/digininja/DVWA (README + docs/) | https://owasp.org/www-project-webgoat/ · Docker Hub `webgoat/webgoat` |
| Licence | MIT (mentionnée dans les docs du dépôt P1) | GPL-3.0 (page GitHub DVWA) | GPL-2.0-or-later (LICENSE.txt) |
| Isolation | 1 conteneur, liaison `127.0.0.1` uniquement | docker compose (application + base), liaison locale | 1 conteneur, 2 ports liés à `127.0.0.1` |
| Profil pédagogique | OWASP Top 10, moderne (SPA), sans base de données externe | Classique PHP/MySQL, très documenté | Leçons Java très riches, plus lourd |

## Justification du choix
OWASP Juice Shop est retenu pour le laboratoire P1 car :
1. **Image unique** : un seul conteneur, pas de base de données séparée à gérer (moins de
   surface d'installation, isolation triviale sur `127.0.0.1`).
2. **Licence MIT** permissive et projet OWASP activement maintenu.
3. **Application moderne** (SPA) qui permet des contrôles passifs réalistes
   (empreinte d'en-têtes, endpoint d'authentification, réflexion de recherche).
4. DVWA et WebGoat restent d'excellentes alternatives (respectivement PHP/MariaDB et
   Java/Spring), mais ajoutent une complexité d'installation sans bénéfice pour un audit
   d'en-têtes et de surface HTTP.
