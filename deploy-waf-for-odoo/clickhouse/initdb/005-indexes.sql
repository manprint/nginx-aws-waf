-- Eseguito al primo avvio (data/clickhouse vuota). Su un'installazione esistente:
--   docker compose exec -T clickhouse clickhouse-client -u waf_admin --password <pwd> --multiquery < clickhouse/initdb/005-indexes.sql
-- Indici di salto per le ricerche puntuali (dettaglio di una richiesta, ricerca per IP): senza, la ricerca
-- di un request_id legge tutta la retention. MATERIALIZE indicizza i dati già presenti (in background).
ALTER TABLE waf.events ADD INDEX IF NOT EXISTS idx_request_id request_id TYPE bloom_filter(0.001) GRANULARITY 1;
ALTER TABLE waf.events ADD INDEX IF NOT EXISTS idx_client_ip client_ip TYPE bloom_filter(0.01) GRANULARITY 1;
ALTER TABLE waf.matches ADD INDEX IF NOT EXISTS idx_request_id request_id TYPE bloom_filter(0.001) GRANULARITY 1;
ALTER TABLE waf.matches ADD INDEX IF NOT EXISTS idx_client_ip client_ip TYPE bloom_filter(0.01) GRANULARITY 1;
ALTER TABLE waf.events MATERIALIZE INDEX idx_request_id;
ALTER TABLE waf.events MATERIALIZE INDEX idx_client_ip;
ALTER TABLE waf.matches MATERIALIZE INDEX idx_request_id;
ALTER TABLE waf.matches MATERIALIZE INDEX idx_client_ip;
