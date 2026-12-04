#!/usr/bin/env python3
"""Genera due dashboard ClickHouse:
  grafana/dashboards/waf-blocked.json  "WAF Bloccate"  solo le richieste bloccate (403), con regola decisiva e payload
  grafana/dashboards/waf-counted.json  "WAF In count"  richieste passate ma matchate da regole in count (bloccherebbero)

  python3 grafana/waf-blocked-count.py   # riscrive i JSON; Grafana li ricarica da solo in ~10 s
Modifica questo file, non i JSON.
"""
import json
import pathlib
import sys

OUT_DIR = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent / "dashboards"
DS = {"type": "grafana-clickhouse-datasource", "uid": "ch"}

# ---- frammenti SQL comuni ----------------------------------------------------------------------
QDEC = "decodeURLComponent(e.query)"
URL = f"concat(e.path, if(e.query = '', '', concat('?', {QDEC})))"
RULE_B = "if(e.terminating_type = 'RATE_BASED', 'RateLimit', replaceRegexpOne(e.terminating_rule, '^[^/]*/', ''))"


def filters(a, rule_expr):
    """Filtri comuni; a = alias della tabella con site_id/method/client_ip/path."""
    return " AND ".join([
        f"('__all__' IN (${{site:singlequote}}) OR {a}.site_id IN (${{site:singlequote}}))",
        f"('__all__' IN (${{regola:singlequote}}) OR {rule_expr} IN (${{regola:singlequote}}))",
        f"('__all__' IN (${{metodo:singlequote}}) OR {a}.method IN (${{metodo:singlequote}}))",
        f"(${{ip:sqlstring}} = '' OR {a}.client_ip = ${{ip:sqlstring}})",
        f"(${{percorso:sqlstring}} = '' OR startsWith({a}.path, ${{percorso:sqlstring}}))",
        "(${cerca:sqlstring} = '' OR positionCaseInsensitive(concat(e.host, ' ', e.path, '?', " + QDEC +
        ", ' ', ifNull(t.value, ''), ' ', e.request_body, ' ', e.user_agent), ${cerca:sqlstring}) > 0)",
    ])


# Bloccate: evento BLOCK + match della regola decisiva (t)
B_FROM = ("FROM waf.events e LEFT JOIN (SELECT request_id, rule_id, rule_name, rule_group, variable, value "
          "FROM waf.matches WHERE $__timeFilter(ts)) t ON t.request_id = e.request_id AND t.rule_id = e.terminating_rule_id "
          f"WHERE $__timeFilter(e.ts) AND e.action = 'BLOCK' AND {filters('e', RULE_B)}")

# In count: un match (t) per regola in count su una richiesta passata (e)
C_FROM = ("FROM waf.matches t INNER JOIN (SELECT request_id, host, scheme, uri, path, query, status, country, user_agent, "
          "request_body, waf_mode, request_time FROM waf.events WHERE $__timeFilter(ts) AND action = 'ALLOW') e "
          "ON e.request_id = t.request_id "
          "WHERE $__timeFilter(t.ts) AND t.request_action = 'ALLOW' AND t.post_terminating = 0 "
          f"AND (t.configured_action = 'COUNT' OR e.waf_mode = 'count') AND {filters('t', 't.rule_name')}")


# ---- helper pannelli -----------------------------------------------------------------------------
_id = [0]


def nid():
    _id[0] += 1
    return _id[0]


def target(sql, qtype="table"):
    return {"datasource": DS, "editorType": "sql", "queryType": qtype, "format": 0 if qtype == "timeseries" else 1,
            "rawSql": sql, "refId": "A"}


def stat(title, sql, x, w, color, desc=""):
    return {"type": "stat", "title": title, "description": desc, "id": nid(), "datasource": DS,
            "gridPos": {"x": x, "y": 0, "w": w, "h": 4}, "targets": [target(sql)],
            "fieldConfig": {"defaults": {"color": {"mode": "fixed", "fixedColor": color}, "unit": "short"}, "overrides": []},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                        "colorMode": "background", "graphMode": "none", "textMode": "value"}}


def ov(name, *props):
    return {"matcher": {"id": "byName", "options": name}, "properties": [{"id": k, "value": v} for k, v in props]}


def width(name, w):
    return ov(name, ("custom.width", w))


def wrap(name, color=None):
    props = [("custom.cellOptions", {"type": "color-text" if color else "auto", "wrapText": True})]
    if color:
        props.append(("color", {"mode": "fixed", "fixedColor": color}))
    return ov(name, *props)


def table(title, sql, grid, overrides=(), desc="", sort=None, cell_height="sm", header=True):
    p = {"type": "table", "title": title, "description": desc, "id": nid(), "datasource": DS, "gridPos": grid,
         "targets": [target(sql)],
         "fieldConfig": {"defaults": {"custom": {"filterable": True, "inspect": True, "cellOptions": {"type": "auto"}}},
                         "overrides": list(overrides)},
         "options": {"showHeader": header, "cellHeight": cell_height, "footer": {"show": False}}}
    if sort:
        p["options"]["sortBy"] = [{"displayName": sort, "desc": True}]
    return p


def timeseries(title, sql, grid, desc=""):
    return {"type": "timeseries", "title": title, "description": desc, "id": nid(), "datasource": DS, "gridPos": grid,
            "targets": [target(sql, "timeseries")],
            "fieldConfig": {"defaults": {"custom": {"drawStyle": "bars", "fillOpacity": 80, "stacking": {"mode": "normal"},
                                                    "lineWidth": 1}, "unit": "short"}, "overrides": []},
            "options": {"legend": {"displayMode": "table", "placement": "right", "calcs": ["sum"]},
                        "tooltip": {"mode": "multi", "sort": "desc"}}}


def row(title, y, rid=False):
    r = {"type": "row", "title": title, "id": nid(), "collapsed": False, "gridPos": {"x": 0, "y": y, "w": 24, "h": 1},
         "panels": []}
    return r


def link_rid(uid, slug):
    return ov("request_id", ("custom.width", 95),
              ("links", [{"title": "Payload e dettaglio",
                          "url": f"/d/{uid}/{slug}?${{__url_time_range}}&${{site:queryparam}}&var-rid=${{__data.fields.request_id}}#dettaglio"}]))


def link_ip(uid, slug):
    return ov("IP", ("custom.width", 115),
              ("links", [{"title": "Solo questo IP",
                          "url": f"/d/{uid}/{slug}?${{__url_time_range}}&${{site:queryparam}}&var-ip=${{__value.raw}}"}]))


def link_rule(uid, slug):
    return ov("Regola", ("links", [{"title": "Solo questa regola",
                                    "url": f"/d/{uid}/{slug}?${{__url_time_range}}&${{site:queryparam}}&var-regola=${{__value.raw}}"}]))


def link_path(uid, slug):
    return ov("Percorso", ("links", [{"title": "Solo questo percorso",
                                      "url": f"/d/{uid}/{slug}?${{__url_time_range}}&${{site:queryparam}}&var-percorso=${{__value.raw}}"}]))


COMMON_OV = [ov("Ora", ("unit", "dateTimeAsIso"), ("custom.width", 165)), width("Paese", 55), width("Metodo", 65),
             width("Stato", 55), width("Dove", 160), wrap("URL"), wrap("Payload (valore matchato)", "orange"),
             wrap("Body"), width("User-Agent", 200)]


# ---- dettaglio richiesta ($rid), uguale nelle due dashboard ----------------------------------------
def detail(y):
    rid = "${rid:sqlstring}"
    p = [row("Dettaglio richiesta: $rid (clic su request_id nella tabella)", y)]
    p[0]["id"] = 900
    p.append(table("Richiesta", (
        "SELECT k AS Campo, v AS Valore FROM (SELECT ['Esito', 'Ora (UTC)', 'Sito', 'Metodo', 'URL', 'Stato HTTP', 'IP client', "
        "'Paese / ASN', 'User-Agent', 'Referer', 'Content-Type', 'Dimensione richiesta', 'Modalità WAF', "
        "'Esito senza override (AWS default)', 'request_id'] AS ks, ["
        "if(action = 'BLOCK', concat('⛔ BLOCCATA da ', terminating_rule), if(action = 'ALLOW', '✅ passata', action)), "
        "toString(ts), site_id, method, concat(scheme, '://', host, uri), toString(status), client_ip, "
        "if(country = '' AND asn = 0, '—', concat(country, ' / AS', toString(asn), ' ', as_org)), user_agent, referer, "
        "content_type, concat(toString(request_length), ' byte'), waf_mode, "
        "concat(aws_default_action, if(aws_default_rule = '', '', concat(' (', aws_default_rule, ')'))), request_id] AS vs "
        f"FROM waf.events WHERE request_id = {rid} LIMIT 1) ARRAY JOIN ks AS k, vs AS v"),
        {"x": 0, "y": y + 1, "w": 10, "h": 12}, [width("Campo", 190), wrap("Valore")]))
    p.append(table("Regole che hanno trovato qualcosa (payload completo)", (
        "SELECT if(m.rule_id = e.terminating_rule_id AND e.action = 'BLOCK', '⛔ ha bloccato', "
        "if(m.post_terminating = 1, 'dopo il blocco', if(m.configured_action = 'COUNT', '🟡 in count', m.configured_action))) AS Ruolo, "
        "m.rule_name AS Regola, m.rule_group AS Gruppo, waf_causa(m.rule_name, '') AS Causa, waf_dove(m.variable) AS Dove, "
        "m.variable AS Variabile, m.value AS `Payload (valore matchato)` FROM waf.matches m LEFT JOIN "
        f"(SELECT request_id, terminating_rule_id, action FROM waf.events WHERE request_id = {rid}) e ON e.request_id = m.request_id "
        f"WHERE m.request_id = {rid} ORDER BY m.post_terminating, m.rule_id"),
        {"x": 10, "y": y + 1, "w": 14, "h": 12},
        [width("Ruolo", 120), wrap("Causa"), wrap("Payload (valore matchato)", "orange"),
         ov("Ruolo", ("custom.cellOptions", {"type": "color-text"}),
            ("mappings", [{"type": "regex", "options": {"pattern": "⛔.*", "result": {"color": "red", "index": 0}}},
                          {"type": "regex", "options": {"pattern": "🟡.*", "result": {"color": "yellow", "index": 1}}}]))]))
    p.append(table("Parametri della query string (decodificati)", (
        "SELECT splitByChar('=', kv)[1] AS Parametro, "
        "replaceAll(decodeURLComponent(substring(kv, length(splitByChar('=', kv)[1]) + 2)), ',', ', ') AS Valore, "
        "length(kv) AS Byte FROM (SELECT arrayJoin(splitByChar('&', query)) AS kv "
        f"FROM waf.events WHERE request_id = {rid} AND query != '' LIMIT 1)"),
        {"x": 0, "y": y + 13, "w": 24, "h": 8}, [width("Parametro", 160), width("Byte", 70), wrap("Valore")],
        desc="Query string spezzata per parametro e decodificata (%2C → ,). Byte = lunghezza grezza del parametro.",
        cell_height="lg"))
    p.append(table("Body della richiesta (se registrato)",
                   f"SELECT request_body AS Body FROM waf.events WHERE request_id = {rid} AND request_body != '' LIMIT 1",
                   {"x": 0, "y": y + 21, "w": 24, "h": 7}, [wrap("Body")], header=False, cell_height="lg"))
    p.append(table("Header della richiesta", (
        "SELECT k AS Header, v AS Valore FROM (SELECT mapKeys(request_headers) AS ks, mapValues(request_headers) AS vs "
        f"FROM waf.events WHERE request_id = {rid} LIMIT 1) ARRAY JOIN ks AS k, vs AS v ORDER BY k"),
        {"x": 0, "y": y + 28, "w": 24, "h": 8}, [width("Header", 220), wrap("Valore")]))
    return p


# ---- variabili --------------------------------------------------------------------------------------
def var_query(name, label, sql):
    return {"name": name, "label": label, "type": "query", "datasource": DS, "multi": True, "includeAll": True,
            "allValue": "'__all__'", "current": {"text": ["All"], "value": ["$__all"]}, "refresh": 2, "sort": 1,
            "query": sql}


def var_text(name, label):
    return {"name": name, "label": label, "type": "textbox", "query": "", "current": {"text": "", "value": ""}}


def variables(rule_sql):
    return [
        var_query("site", "Sito", "SELECT DISTINCT site_id FROM waf.agg_requests_1m WHERE minute > now() - INTERVAL 30 DAY ORDER BY site_id"),
        var_query("regola", "Regola", rule_sql),
        {"name": "metodo", "label": "Metodo", "type": "custom", "multi": True, "includeAll": True, "allValue": "'__all__'",
         "query": "GET,POST,PUT,PATCH,DELETE,HEAD,OPTIONS", "current": {"text": ["All"], "value": ["$__all"]}, "options": []},
        var_text("ip", "IP"),
        var_text("percorso", "Percorso (inizia con)"),
        var_text("cerca", "Cerca (URL, payload, body, UA)"),
        var_text("rid", "request_id"),
    ]


def dashboard(uid, title, desc, rule_sql, panels):
    return {"uid": uid, "title": title, "tags": ["waf"], "description": desc, "schemaVersion": 39, "editable": True,
            "time": {"from": "now-24h", "to": "now"}, "refresh": "30s", "timezone": "browser", "graphTooltip": 1,
            "links": [{"type": "dashboards", "tags": ["waf"], "asDropdown": True, "title": "Altre dashboard WAF"}],
            "templating": {"list": variables(rule_sql)}, "panels": panels}


# ---- WAF Bloccate -------------------------------------------------------------------------------------
def blocked():
    _id[0] = 0
    uid, slug = "waf-blocked", "waf-bloccate"
    p = [
        stat("Richieste bloccate", f"SELECT count() {B_FROM}", 0, 6, "red"),
        stat("IP distinti", f"SELECT uniq(e.client_ip) {B_FROM}", 6, 6, "orange"),
        stat("Percorsi distinti", f"SELECT uniq(e.path) {B_FROM}", 12, 6, "purple"),
        stat("Regole che hanno bloccato", f"SELECT uniq({RULE_B}) {B_FROM}", 18, 6, "blue"),
        timeseries("Blocchi nel tempo per regola",
                   f"SELECT $__timeInterval(e.ts) AS time, {RULE_B} AS regola, count() AS blocchi {B_FROM} GROUP BY time, regola ORDER BY time",
                   {"x": 0, "y": 4, "w": 24, "h": 8}),
        table("Blocchi raggruppati per regola e percorso (clic su Regola/Percorso per filtrare)", (
            f"SELECT {RULE_B} AS Regola, any(t.rule_group) AS Gruppo, waf_causa(any(t.rule_name), any(e.terminating_type)) AS Causa, "
            "waf_dove(any(t.variable)) AS Dove, e.path AS Percorso, count() AS Richieste, uniq(e.client_ip) AS IP, "
            f"any(substring(t.value, 1, 200)) AS `Payload (valore matchato)`, max(e.ts) AS Ultima {B_FROM} "
            "GROUP BY Regola, Percorso ORDER BY Richieste DESC LIMIT 200"),
            {"x": 0, "y": 12, "w": 24, "h": 9},
            [link_rule(uid, slug), link_path(uid, slug), ov("Ultima", ("unit", "dateTimeAsIso"), ("custom.width", 165)),
             width("Richieste", 85), width("IP", 60), width("Dove", 160), wrap("Causa"), wrap("Percorso"),
             wrap("Payload (valore matchato)", "orange")], sort="Richieste"),
        table("Richieste bloccate (ultime 1000) — clic su request_id per payload completo, su IP per filtrarlo", (
            f"SELECT e.ts AS Ora, e.client_ip AS IP, e.country AS Paese, e.method AS Metodo, substring({URL}, 1, 400) AS URL, "
            f"e.status AS Stato, {RULE_B} AS Regola, t.rule_group AS Gruppo, "
            "if(t.rule_name = 'GeoBlock', concat('Paese bloccato: ', e.country), waf_causa(t.rule_name, e.terminating_type)) AS Causa, "
            "waf_dove(t.variable) AS Dove, substring(t.value, 1, 400) AS `Payload (valore matchato)`, "
            "substring(e.request_body, 1, 300) AS Body, e.user_agent AS `User-Agent`, e.site_id AS Sito, e.request_id AS request_id "
            f"{B_FROM} ORDER BY e.ts DESC LIMIT 1000"),
            {"x": 0, "y": 21, "w": 24, "h": 16},
            COMMON_OV + [link_rid(uid, slug), link_ip(uid, slug), link_rule(uid, slug), width("Regola", 210),
                         width("Sito", 70), wrap("Causa", "red")],
            desc="Una riga per richiesta bloccata. Regola = regola che ha deciso il 403; Payload = valore che l'ha fatta scattare "
                 "(per le SizeRestrictions è la dimensione in byte). URL con query decodificata."),
    ]
    p += detail(37)
    return dashboard(uid, "WAF Bloccate", "Solo le richieste bloccate dal WAF: regola decisiva, causa, dove e payload.",
                     "SELECT DISTINCT if(terminating_type = 'RATE_BASED', 'RateLimit', replaceRegexpOne(terminating_rule, '^[^/]*/', '')) "
                     "FROM waf.events WHERE ts > now() - INTERVAL 30 DAY AND action = 'BLOCK' ORDER BY 1", p)


# ---- WAF In count -------------------------------------------------------------------------------------
def counted():
    _id[0] = 0
    uid, slug = "waf-counted", "waf-in-count"
    p = [
        stat("Richieste passate in count", f"SELECT uniq(t.request_id) {C_FROM}", 0, 6, "yellow",
             "Richieste consentite che una regola avrebbe bloccato se non fosse in count."),
        stat("Match di regole in count", f"SELECT count() {C_FROM}", 6, 6, "orange"),
        stat("IP distinti", f"SELECT uniq(t.client_ip) {C_FROM}", 12, 6, "purple"),
        stat("Regole in count che scattano", f"SELECT uniq(t.rule_name) {C_FROM}", 18, 6, "blue"),
        timeseries("Match in count nel tempo per regola",
                   f"SELECT $__timeInterval(t.ts) AS time, t.rule_name AS regola, count() AS match {C_FROM} GROUP BY time, regola ORDER BY time",
                   {"x": 0, "y": 4, "w": 24, "h": 8}),
        table("Regole in count raggruppate per percorso (clic su Regola/Percorso per filtrare)", (
            "SELECT t.rule_name AS Regola, any(t.rule_group) AS Gruppo, waf_causa(t.rule_name, '') AS Causa, "
            "waf_dove(any(t.variable)) AS Dove, t.path AS Percorso, count() AS Richieste, uniq(t.client_ip) AS IP, "
            f"any(substring(t.value, 1, 200)) AS `Payload (valore matchato)`, max(t.ts) AS Ultima {C_FROM} "
            "GROUP BY Regola, Percorso ORDER BY Richieste DESC LIMIT 200"),
            {"x": 0, "y": 12, "w": 24, "h": 9},
            [link_rule(uid, slug), link_path(uid, slug), ov("Ultima", ("unit", "dateTimeAsIso"), ("custom.width", 165)),
             width("Richieste", 85), width("IP", 60), width("Dove", 160), wrap("Causa"), wrap("Percorso"),
             wrap("Payload (valore matchato)", "orange")], sort="Richieste",
            desc="Utile per il tuning: quali eccezioni scattano davvero e su quali percorsi (vedi known_issue/)."),
        table("Richieste passate con regola in count (ultime 1000) — clic su request_id per payload completo", (
            f"SELECT t.ts AS Ora, t.client_ip AS IP, e.country AS Paese, t.method AS Metodo, substring({URL}, 1, 400) AS URL, "
            "e.status AS Stato, t.rule_name AS Regola, t.rule_group AS Gruppo, waf_causa(t.rule_name, '') AS Causa, "
            "waf_dove(t.variable) AS Dove, substring(t.value, 1, 400) AS `Payload (valore matchato)`, "
            "substring(e.request_body, 1, 300) AS Body, e.user_agent AS `User-Agent`, t.site_id AS Sito, t.request_id AS request_id "
            f"{C_FROM} ORDER BY t.ts DESC LIMIT 1000"),
            {"x": 0, "y": 21, "w": 24, "h": 16},
            COMMON_OV + [link_rid(uid, slug), link_ip(uid, slug), link_rule(uid, slug), width("Regola", 210),
                         width("Sito", 70), wrap("Causa", "yellow")],
            desc="Una riga per regola in count che ha trovato qualcosa su una richiesta poi consentita."),
    ]
    p += detail(37)
    return dashboard(uid, "WAF In count", "Richieste passate ma matchate da regole in count: cosa verrebbe bloccato togliendo l'eccezione.",
                     "SELECT DISTINCT rule_name FROM waf.matches WHERE ts > now() - INTERVAL 30 DAY "
                     "AND request_action = 'ALLOW' AND configured_action = 'COUNT' ORDER BY 1", p)


for name, d in (("waf-blocked.json", blocked()), ("waf-counted.json", counted())):
    (OUT_DIR / name).write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
    print("scritto", OUT_DIR / name)
