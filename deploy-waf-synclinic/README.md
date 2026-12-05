# deploy-waf-synclinic: WAF davanti a Odoo Synclinic (test-develop)

```
client ──:80──► VM 10.10.16.205 ──► DinD dind-test-develop :80 ──► waf ──► nginx ──┬──► odoo:8069 / :8072
                                                                                   └──► grafana (/grafana/)
waf ── log ──► metrics (Vector) ──► clickhouse (waf.events/matches) + prometheus ──► grafana
```

| URL | Cosa |
|---|---|
| http://10.10.16.205/ | Odoo |
| http://10.10.16.205/grafana/ | Grafana, cartella **WAF** (10 dashboard; **WAF Bloccate** e **WAF In count** per regola e payload). Utente `admin`, password `GF_ADMIN_PASSWORD` in `.env` |

| Dove | Percorso |
|---|---|
| VM | `ubuntu@10.10.16.205`, compose DinD `/home/ubuntu/docker/dind-test-develop/compose.yml` (porte: 80, 5432, 2376 loopback) |
| DinD | `docker exec -it -u alpine dind-test-develop bash` → `/home/alpine/docker/synclinic/waf` (questa cartella) |
| Odoo | `/home/alpine/docker/synclinic/odoo` (rete docker esterna `synclinic`, container `odoo`) |

Solo HTTP, porta 80. La 8069 non è più esposta fuori dal DinD. Tutti i dati stanno in bind mount
(`config/`, `nginx/`, `logs/`, `data/`).

Password in `.env` (chmod 600, fuori da git, modello `.env.example`): admin di Grafana e utenti
ClickHouse `waf_admin`/`waf_ingest`/`waf_ro`. `GF_ADMIN_PASSWORD` vale solo al primo avvio; per
cambiarla dopo: `docker compose exec grafana grafana cli admin reset-admin-password <nuova>`.

| Servizio | Ruolo |
|---|---|
| `waf` | unico servizio esposto (:80) |
| `nginx` | routing (Odoo, Grafana, future rotte synclinic) |
| `metrics` | Vector: log WAF → ClickHouse, data/raw JSONL, metriche :9598 |
| `clickhouse` | log del WAF, `mem_limit 2g`, non esposto |
| `prometheus` | metriche, 15 giorni, non esposto |
| `grafana` | dashboard, solo via /grafana/ (passa dal WAF; Grafana Live disattivato) |
| `init-dirs` | permessi delle cartelle in data/, poi esce |

## WAF

`config/sites/synclinic.yaml`: profilo **`aws-default`** (web ACL AWS one-click: IpReputation,
CommonRuleSet, KnownBadInputs), tutte le regole attive, **in blocco**, senza eccezioni per Odoo.
Le modifiche si applicano da sole entro 10 secondi.

```sh
bin/waf-blocks                 # oggi (UTC): regole che bloccano, regola+percorso, ultimi blocchi
bin/waf-blocks all 50          # tutti i giorni, top 50
bin/waf-blocks show <rid>      # dettaglio: regole matchate, variabile e valore
bin/waf-blocks tail            # blocchi in tempo reale
docker compose exec waf wafctl explain synclinic    # regole attive e azioni
```

In Grafana: **WAF Rules & Tuning** (regole che matchano/bloccano), **WAF Richieste** (singole
richieste, dettaglio per `rid`), **WAF Traffic overview**. Anche il traffico di Grafana passa dal WAF
(percorsi `/grafana/`): filtrarlo con il campo di ricerca del percorso.

Il `rid` è lo stesso in `logs/access.log`, in `data/raw/<giorno UTC>/events.jsonl`, in ClickHouse e
nel log di nginx (`docker compose logs nginx`). La pagina 403 del WAF non lo mostra.

Tuning: in `synclinic.yaml` ci sono gli esempi (`rule_action_overrides`, `path_overrides`). Per
avere le eccezioni Odoo già pronte si usa `profile: odoo-14`. `Host: localhost`/`127.0.0.1` viene
bloccato (`Host_localhost_HEADER`): per i test usare l'IP della VM.

## nginx, struttura estensibile

| File | Contenuto |
|---|---|
| `nginx/conf.d/00-http.conf` | globali: resolver docker, real IP dal WAF, map, log, gzip |
| `nginx/conf.d/10-upstreams.conf` | upstream (`zone` + `resolve`: seguono i cambi di IP dei container) |
| `nginx/conf.d/20-synclinic.conf` | virtual host di default, include `locations/synclinic/*.conf` |
| `nginx/locations/synclinic/10-odoo.conf` | `/` → 8069, `/longpolling` → 8072 |
| `nginx/locations/synclinic/50-grafana.conf` | `/grafana/` → grafana:3000 |
| `nginx/locations/synclinic/90-example.conf.sample` | modello per nuove rotte synclinic |
| `nginx/snippets/proxy-headers.conf`, `proxy-odoo.conf` | header e timeout comuni |

Per aggiungere una rotta: upstream in `10-upstreams.conf` (il container deve stare sulla rete
`synclinic`), un nuovo `locations/synclinic/NN-nome.conf`, poi
`docker compose exec nginx nginx -t && docker compose exec nginx nginx -s reload`.
Per un nuovo virtual host: `conf.d/30-nome.conf` + `locations/nome/` +
`config/sites/nome.yaml` (WAF).

## Operazioni

```sh
docker compose up -d | ps | logs -f waf
docker compose exec nginx nginx -s reload        # dopo modifiche in nginx/ (non si ricarica da solo)
docker compose exec waf wafctl stats --by rule    # statistiche da ClickHouse
curl -s 127.0.0.1:9598/metrics | grep ^waf_      # metriche Prometheus (solo dentro il DinD)
docker compose run --rm geoip-dbip && docker compose restart metrics   # paese/ASN (opzionale)
```

Aggiornare dal repo (`deploy-waf-synclinic/` è la sorgente). Prima un backup in
`/home/alpine/docker/synclinic/backup/waf-<data>`: i file senza `data` e `logs`, `data/state` e
`data/grafana/grafana.db` (di uid 472: si copia con un container, a Grafana fermo). Poi dalla root del repo:

```sh
git archive HEAD:deploy-waf-synclinic | ssh ubuntu@10.10.16.205 \
  'docker exec -i -u alpine dind-test-develop tar -C /home/alpine/docker/synclinic/waf -xmf - --exclude=data --exclude=logs'
```

e nel DinD `docker compose up -d`. `.env` non è nel repo e resta com'è.

### Alert

Regole in `grafana/provisioning/alerting/waf-alerts.yaml` (Grafana ▸ Alerting, cartella WAF).
Notifiche su Telegram: `ALERT_TELEGRAM_BOT_TOKEN` e `ALERT_TELEGRAM_CHAT_ID` in `.env`, poi
`docker compose up -d grafana` (`grafana/start/start.sh` aggiunge contact point e policy; svuotando
le variabili li rimuove al riavvio successivo). Senza, Grafana non notifica nessuno.

I container hanno `no-new-privileges` e log Docker a rotazione (3 file da 10 MB). I body delle
richieste che nginx bufferizza (upload fino a 200 MB) vanno su disco in `/var/cache/nginx`, non nel
tmpfs `/tmp`.

## Dati sensibili e spazio disco

- Vector (`vector/node.yaml`) maschera password, token e sessioni, anche nei form Odoo
  `{"name":"new_password","value":...}` e nelle chiamate XML-RPC/JSON-RPC. Il body si salva solo
  per le richieste con un match, un errore o un blocco di default (`WAF_AUDIT_REQUEST_BODY=all`
  nell'ambiente di `metrics` per salvarlo sempre).
- `logs/audit.log` (richieste in chiaro, leggibile solo da root) ruota ogni 24 h
  (`WAF_AUDIT_MAX_AGE_HOURS`); le copie ruotate restano 24 h.
- ClickHouse tiene solo `query_log` (7 giorni) tra i log di sistema (`clickhouse/config.d/waf.xml`).

Dopo un aggiornamento che porta questi file su un'installazione esistente, una volta nel DinD:

```sh
docker compose up -d
set -a; . ./.env; set +a
for f in clickhouse/cleanup-system-logs.sql clickhouse/redact-existing.sql clickhouse/initdb/005-indexes.sql; do
  docker compose exec -T clickhouse clickhouse-client -u waf_admin --password "$WAF_CH_ADMIN_PASSWORD" --multiquery < "$f"
done
```

Rollback della porta del DinD sulla VM: `compose.yml.bak-*` in `/home/ubuntu/docker/dind-test-develop/`,
poi `docker compose up -d` (ricrea il DinD, i container interni ripartono da soli).

## Dashboard Bloccate / In count

- **WAF Bloccate** (`/grafana/d/waf-blocked`): solo le richieste con 403, con regola decisiva, causa, dove ha trovato il contenuto e payload.
- **WAF In count** (`/grafana/d/waf-counted`): richieste passate su cui ha trovato qualcosa una regola in count. Mostra cosa verrebbe bloccato togliendo le eccezioni di `known_issue/`.
- Filtri: sito, regola, metodo, IP, percorso (prefisso), ricerca libera su URL, payload, body e User-Agent. Clic su `request_id` per il dettaglio con il payload completo, la query string decodificata parametro per parametro, il body e gli header.
- Le due dashboard vengono generate da `grafana/waf-blocked-count.py`: si modifica lo script e poi si lancia `python3 grafana/waf-blocked-count.py`.
