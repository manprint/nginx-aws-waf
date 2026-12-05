-- Applica ai log già salvati la redazione di vector/node.yaml (password, token, chiavi, sessioni) e
-- svuota il body delle richieste pulite (nessun match, errore o blocco), come fa ora Vector.
-- Da eseguire una volta dopo l'aggiornamento di vector/node.yaml:
--   docker compose exec -T clickhouse clickhouse-client -u waf_admin --password <pwd> --multiquery < clickhouse/redact-existing.sql
-- Le funzioni waf_redact_* restano disponibili per query manuali.

CREATE OR REPLACE FUNCTION waf_redact_uri AS (s) -> replaceRegexpAll(s, '(?i)([?&;][^=&?]*(?:pass|pwd|secret|token|jwt|otp|csrf|credential|cvv|cvc|api[_-]?key|access[_-]?key|private[_-]?key|sess(?:ion)?[_-]?id|auth[_-]?code)[^=&]*=)[^&]*', '\\1[REDACTED]');
CREATE OR REPLACE FUNCTION waf_redact_qs AS (s) -> replaceRegexpAll(s, '(?i)((?:^|[?&;])[^=&?]*(?:pass|pwd|secret|token|jwt|otp|csrf|credential|cvv|cvc|api[_-]?key|access[_-]?key|private[_-]?key|sess(?:ion)?[_-]?id|auth[_-]?code)[^=&]*=)[^&]*', '\\1[REDACTED]');
-- chiave=valore, JSON "chiave": valore, JSON name/value (form Odoo), multipart
CREATE OR REPLACE FUNCTION waf_redact_kv AS (s) ->
    replaceRegexpAll(replaceRegexpAll(replaceRegexpAll(replaceRegexpAll(waf_redact_qs(s),
        '(?i)("[^"]*(?:pass|pwd|secret|token|jwt|otp|csrf|credential|cvv|cvc|api[_-]?key|access[_-]?key|private[_-]?key|sess(?:ion)?[_-]?id|auth[_-]?code)[^"]*"\\s*:\\s*)(?:"(?:[^"\\\\]|\\\\.)*"?|-?[0-9][0-9.eE+-]*)', '\\1"[REDACTED]"'),
        '(?i)("name"\\s*:\\s*"[^"]*(?:pass|pwd|secret|token|jwt|otp|csrf|credential|cvv|cvc|api[_-]?key|access[_-]?key|private[_-]?key|sess(?:ion)?[_-]?id|auth[_-]?code)[^"]*"\\s*,\\s*"value"\\s*:\\s*)"(?:[^"\\\\]|\\\\.)*"?', '\\1"[REDACTED]"'),
        '(?i)("value"\\s*:\\s*)"(?:[^"\\\\]|\\\\.)*"(\\s*,\\s*"name"\\s*:\\s*"[^"]*(?:pass|pwd|secret|token|jwt|otp|csrf|credential|cvv|cvc|api[_-]?key|access[_-]?key|private[_-]?key|sess(?:ion)?[_-]?id|auth[_-]?code)[^"]*")', '\\1"[REDACTED]"\\2'),
        '(?i)(name="[^"]*(?:pass|pwd|secret|token|jwt|otp|csrf|credential|cvv|cvc|api[_-]?key|access[_-]?key|private[_-]?key|sess(?:ion)?[_-]?id|auth[_-]?code)[^"]*"[^\\r\\n]*\\r?\\n(?:[^\\r\\n]+\\r?\\n)*\\r?\\n)[^\\r\\n]*', '\\1[REDACTED]');
-- XML-RPC / JSON-RPC di Odoo (password posizionale)
CREATE OR REPLACE FUNCTION waf_redact_rpc AS (s) -> multiIf(
    match(s, '(?is)<methodName>\\s*(?:create_database|duplicate_database|drop|dump|restore|rename|change_admin_password|migrate_databases)\\s*</methodName>'),
        replaceRegexpAll(replaceRegexpAll(s, '(?i)<string>[^<]*', '<string>[REDACTED]'), '(?i)<value>[^<]+', '<value>[REDACTED]'),
    match(s, '"service"\\s*:\\s*"(?:common|object)"'),
        replaceRegexpAll(s, '("args"\\s*:\\s*\\[\\s*(?:"(?:[^"\\\\]|\\\\.)*"|[^,\\]"]*)\\s*,\\s*(?:"(?:[^"\\\\]|\\\\.)*"|[^,\\]"]*)\\s*,\\s*)"(?:[^"\\\\]|\\\\.)*"?', '\\1"[REDACTED]"'),
    match(s, '"service"\\s*:\\s*"db"'),
        replaceRegexpAll(s, '("args"\\s*:\\s*)\\[(?:[^\\]"]|"(?:[^"\\\\]|\\\\.)*")*\\]?', '\\1"[REDACTED]"'),
    replaceRegexpAll(s, '(?is)(<methodName>\\s*(?:login|authenticate|execute|execute_kw|exec_workflow|render_report|report|report_get)\\s*</methodName>\\s*<params>\\s*<param>.*?</param>\\s*<param>.*?</param>\\s*<param>\\s*<value>\\s*(?:<string>)?)[^<]*', '\\1[REDACTED]'));
CREATE OR REPLACE FUNCTION waf_redact_text AS (s) -> waf_redact_rpc(waf_redact_kv(s));
CREATE OR REPLACE FUNCTION waf_redact_header AS (k, v, cookie) -> multiIf(
    match(k, '(?i)^(cookie|set-cookie)$'), cookie,
    match(k, '(?i)(?:authorization|pass|pwd|secret|token|jwt|otp|csrf|credential|api[_-]?key|access[_-]?key|private[_-]?key|session|auth[_-]?code)'), '[REDACTED]',
    match(k, '(?i)^(referer|location)$'), waf_redact_uri(v),
    v);

ALTER TABLE waf.events UPDATE
    uri = waf_redact_uri(uri),
    query = waf_redact_qs(query),
    referer = waf_redact_uri(referer),
    request_body = if(action != 'ALLOW' OR shadow_action != 'ALLOW' OR fail_reason != ''
                      OR request_id IN (SELECT request_id FROM waf.matches), waf_redact_text(request_body), ''),
    request_headers = mapApply((k, v) -> (k, waf_redact_header(k, v, replaceRegexpAll(v, '=[^;]*', '=[REDACTED]'))), request_headers),
    response_headers = mapApply((k, v) -> (k, waf_redact_header(k, v, replaceRegexpOne(v, '^([^=]*)=[^;]*', '\\1=[REDACTED]'))), response_headers)
WHERE 1 SETTINGS mutations_sync = 1;

-- Valori matchati: per nome della variabile, per contesto, e (dati vecchi) i "value" dei form Odoo sui path delle password
ALTER TABLE waf.matches UPDATE
    value = if(match(variable, '(?i)^[a-z_]+:.*(?:pass|pwd|secret|token|jwt|otp|csrf|credential|cvv|cvc|api[_-]?key|access[_-]?key|private[_-]?key|sess(?:ion)?[_-]?id|auth[_-]?code|session|authorization)')
               OR match(variable, '(?i)^REQUEST_(?:COOKIES:|HEADERS:(?:set-)?cookie$)')
               OR (match(variable, '(?i)^ARGS.*value$') AND match(path, '(?i)pass|pwd')),
               '[REDACTED]', waf_redact_text(value))
WHERE 1 SETTINGS mutations_sync = 1;
