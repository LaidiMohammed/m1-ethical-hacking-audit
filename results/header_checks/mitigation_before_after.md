# Corrective change inside the P1 lab — before / after

Date: 22/12/2026 · Target unchanged: `http://127.0.0.1:3000` (RoE scope)

## Change applied
Juice Shop rebound to `127.0.0.1:3001` (container port 3000) and a hardened
nginx reverse proxy deployed on `127.0.0.1:3000` (config: `config/nginx-p1-proxy.conf`,
network `p1lab`, `restart unless-stopped` on both containers).

```powershell
docker network create p1lab
docker run -d --name juice-shop --network p1lab -p 127.0.0.1:3001:3000 bkimminich/juice-shop
docker run -d --name nginx-p1 --network p1lab -p 127.0.0.1:3000:80 `
  -v "C:/Users/pc/Documents/etude/m1/2P/m1-ethical-hacking-audit/config/nginx-p1-proxy.conf:/etc/nginx/conf.d/default.conf:ro" nginx:alpine
```

## Same check, before and after
Command (identical both times):
```powershell
python src/header_audit.py --url http://127.0.0.1:3000 --label <label> --out results/header_checks/<file>.json
```

| Measure | Before (`before_direct.json`) | After (`after_proxy.json`) |
|---|---|---|
| HTTP status | 200 | 200 |
| `Server` header | absent | `nginx` (version hidden, `server_tokens off`) |
| Missing expected headers | `content-security-policy`, `referrer-policy` | none |
| Body SHA-256 | `e3a20390f6322536ab263894e45906ca7e58f167220bd0db577020deaf8103b9` | `e3a20390f6322536ab263894e45906ca7e58f167220bd0db577020deaf8103b9` |

Identical body hashes show the proxy is transparent: the application response is
unchanged, only the security headers differ.

## Limits
- The CSP is permissive (`'unsafe-inline' 'unsafe-eval'`) to avoid breaking the
  Juice Shop SPA; it is a baseline, not a strong policy.
- The proxy adds a component to the lab: if Docker restarts, both containers
  must be up (`restart unless-stopped` mitigates this).
- Header presence is not proof of exploitability nor of absence of other issues.
