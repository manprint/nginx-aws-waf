-- Elimina i log di sistema disattivati in config.d/waf.xml e le vecchie copie (<tabella>_0, _1, ...) che
-- ClickHouse crea quando cambia la struttura o il TTL di un log. Da eseguire una volta, dopo il riavvio
-- con il nuovo waf.xml:
--   docker compose exec -T clickhouse clickhouse-client -u waf_admin --password <pwd> --multiquery < clickhouse/cleanup-system-logs.sql
-- Controllo dello spazio prima/dopo:
--   SELECT table, formatReadableSize(sum(bytes_on_disk)) FROM system.parts WHERE database = 'system' GROUP BY table ORDER BY sum(bytes_on_disk) DESC
DROP TABLE IF EXISTS system.metric_log SYNC;
DROP TABLE IF EXISTS system.trace_log SYNC;
DROP TABLE IF EXISTS system.text_log SYNC;
DROP TABLE IF EXISTS system.asynchronous_metric_log SYNC;
DROP TABLE IF EXISTS system.part_log SYNC;
DROP TABLE IF EXISTS system.processors_profile_log SYNC;
DROP TABLE IF EXISTS system.query_thread_log SYNC;
DROP TABLE IF EXISTS system.query_views_log SYNC;
DROP TABLE IF EXISTS system.query_metric_log SYNC;
DROP TABLE IF EXISTS system.session_log SYNC;
DROP TABLE IF EXISTS system.opentelemetry_span_log SYNC;
DROP TABLE IF EXISTS system.asynchronous_insert_log SYNC;
DROP TABLE IF EXISTS system.backup_log SYNC;
DROP TABLE IF EXISTS system.blob_storage_log SYNC;
DROP TABLE IF EXISTS system.s3queue_log SYNC;
DROP TABLE IF EXISTS system.error_log SYNC;
DROP TABLE IF EXISTS system.latency_log SYNC;
DROP TABLE IF EXISTS system.background_schedule_pool_log SYNC;
DROP TABLE IF EXISTS system.query_log_0 SYNC;
DROP TABLE IF EXISTS system.query_log_1 SYNC;
DROP TABLE IF EXISTS system.crash_log_0 SYNC;
DROP TABLE IF EXISTS system.crash_log_1 SYNC;
