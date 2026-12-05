# AGENTS.md: nginx_aws_waf

WAF in stile AWS WAF (nginx + ModSecurity, regole one-click AWS). Documentazione in italiano.

| Cartella | Cosa |
|---|---|
| `waf/`, `profiles/`, `wafctl/` (Go) | immagine, profili di prodotto, CLI (`wafctl/internal/render/templates/` = config nginx generate) |
| `deploy-waf/` | WAF all-in-one davanti a un nginx esistente (immagine `ghcr.io/manprint/nginx-aws-waf/aio`) |
| `deploy-waf-for-odoo/` | stack locale Odoo 14 + WAF + ClickHouse/Grafana |
| `deploy-waf-synclinic/` | deploy reale: VM `ubuntu@10.10.16.205`, DinD `dind-test-develop`, in `/home/alpine/docker/synclinic/waf`. WAF aws-default in blocco + nginx + ClickHouse/Prometheus/Grafana (`/grafana/`). Eccezioni temporanee documentate in `known_issue/`. Le dashboard Bloccate e In count si generano con `grafana/waf-blocked-count.py`. Vedi README |
| `docs/` | `config-reference.md` (YAML siti/profili), `tuning.md`, `operations.md` |

Regole:
- Le immagini sono fissate a un tag (`aio:<sha8>`, `nginx:1.31-alpine`); `latest` non va usato nei deploy.
- Nei deploy si usano solo bind mount, niente volumi docker.
- `deploy-waf-synclinic` è la copia sorgente: dopo una modifica va copiata nel DinD (tar via `docker exec -i -u alpine`). I file duplicati nelle altre `deploy*` e i tag delle immagini di infrastruttura devono coincidere: `make check-copies`.
- Sono vietati il push senza autorizzazione e le modifiche agli ambienti di produzione.
- Controlli prima di un commit: `make test-unit lint test-vector check-copies` (gli stessi della CI `.github/workflows/checks.yml`). Golden file: `cd wafctl && go test ./internal/render/ ./internal/awsexport/ -update`.
