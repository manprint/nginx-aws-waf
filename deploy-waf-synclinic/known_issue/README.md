# Known issue

Regole messe in **count** per ora (registrate, non bloccano). Da rivedere.

## SizeRestrictions_QUERYSTRING su `/web/webclient/qweb/` e `/web/webclient/translations/`

- Gruppo: `AWSManagedRulesCommonRuleSet`, regola `SizeRestrictions_QUERYSTRING` (query string > 4096 byte → 403 "Richiesta troppo grande").
- Richieste:
  - `GET /web/webclient/qweb/<hash>?mods=base,web,queue_job,...` (template)
  - `GET /web/webclient/translations/<hash>?mods=base%2Cweb%2C...&lang=it_IT` (traduzioni)
- Odoo 14 carica template e traduzioni del web client passando in `mods` l'elenco di tutti i moduli installati (circa 400), quindi la query string supera il limite.
- Effetto del blocco: il backend Odoo non carica template/traduzioni e l'interfaccia non parte.
- Soluzione temporanea: count solo su quel percorso, in `config/sites/synclinic.yaml`:
  ```yaml
  path_overrides:
    - {path_prefix: /web/webclient/qweb/, rules: {SizeRestrictions_QUERYSTRING: count}}
    - {path_prefix: /web/webclient/translations/, rules: {SizeRestrictions_QUERYSTRING: count}}
  ```
  Sugli altri percorsi la regola resta in blocco.
- Verifica: `docker compose exec waf wafctl explain synclinic`; i match restano visibili in Grafana/ClickHouse (`waf.matches`).

## GenericRFI_BODY su `/web/dataset/call_kw/sh.wqm.quick.menu/is_quick_menu_avail_url`

- Gruppo: `AWSManagedRulesCommonRuleSet`, regola `GenericRFI_BODY` (Remote File Inclusion: un URL `http(s)://` nel body).
- Richiesta: `POST /web/dataset/call_kw/sh.wqm.quick.menu/is_quick_menu_avail_url`, chiamata dal quick menu del tema `sh_backmate_theme_adv` a ogni cambio di pagina. Esempio di body:
  ```json
  {"jsonrpc":"2.0","method":"call","params":{"args":["","http://10.10.16.205/web#action=141&model=clinic.init.run&view_type=list&cids=&menu_id=101"],"model":"sh.wqm.quick.menu","method":"is_quick_menu_avail_url","kwargs":{}}}
  ```
  Il secondo argomento è l'URL della pagina corrente del backend, quindi è un falso positivo.
- Effetto del blocco: 403 su ogni navigazione (visto da 10.10.16.138 e 10.10.7.3); il quick menu non funziona.
- Soluzione temporanea: count solo su quel metodo, in `config/sites/synclinic.yaml`:
  ```yaml
    - {path_prefix: /web/dataset/call_kw/sh.wqm.quick.menu/is_quick_menu_avail_url, rules: {GenericRFI_BODY: count}}
  ```
  Su tutti gli altri `call_kw` la regola resta in blocco.

## Monitoraggio

Dashboard Grafana **WAF In count** (`/grafana/d/waf-counted`): mostra quante volte scattano queste eccezioni, su quali percorsi e con quale payload. Dashboard **WAF Bloccate** (`/grafana/d/waf-blocked`): mostra i nuovi blocchi da valutare.
