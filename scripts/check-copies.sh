#!/usr/bin/env bash
# Le cartelle deploy* devono restare autosufficienti (si copiano così come sono sui server), quindi
# alcuni file sono duplicati. Questo controllo verifica che le copie siano identiche alla sorgente
# deploy-waf-synclinic. Dopo una modifica: copiare il file nelle altre cartelle.
set -euo pipefail
cd "$(dirname "$0")/.."
src=deploy-waf-synclinic
rc=0
same() {
	local f=$1 d
	shift
	for d in "$@"; do
		cmp -s "$src/$f" "$d/$f" || { echo "diverso: $d/$f (sorgente: $src/$f)"; rc=1; }
	done
}
nocomments() { grep -v '^[[:space:]]*--' "$1"; }
same_sql() {
	diff -q <(nocomments "$1") <(nocomments "$2") >/dev/null || { echo "diverso (a parte i commenti): $2 (sorgente: $1)"; rc=1; }
}

same vector/node.yaml deploy deploy-waf deploy-waf-for-odoo
same vector/metrics.yaml deploy-waf
for f in clickhouse/config.d/waf.xml clickhouse/redact-existing.sql clickhouse/cleanup-system-logs.sql \
	clickhouse/initdb/001-schema.sql clickhouse/initdb/002-users.sh; do
	same "$f" deploy
done
# tutto quello che synclinic e odoo hanno in comune (dashboard specifiche e config a parte)
while IFS= read -r f; do
	[[ -f deploy-waf-for-odoo/$f ]] && same "$f" deploy-waf-for-odoo
done < <(cd "$src" && git ls-files -co --exclude-standard -- vector clickhouse grafana prometheus geoip)
same_sql "$src/clickhouse/initdb/001-schema.sql" wafctl/internal/ch/migrations/001-schema.sql
same_sql "$src/clickhouse/initdb/005-indexes.sql" wafctl/internal/ch/migrations/002-indexes.sql
same_sql "$src/clickhouse/initdb/005-indexes.sql" deploy/clickhouse/initdb/003-indexes.sql
# le immagini di infrastruttura hanno lo stesso tag in tutti i compose, Dockerfile e script
# (l'immagine del WAF no: ogni deploy fissa il suo sha8)
mapfile -t files < <(git ls-files -co --exclude-standard | grep -E '(^|/)([^/]*compose[^/]*\.ya?ml|compose/[^/]+\.ya?ml|Dockerfile[^/]*|Makefile|[^/]+\.sh)$')
for img in timberio/vector clickhouse/clickhouse-server grafana/grafana prom/prometheus owasp/modsecurity-crs \
	nginx python caronc/apprise golang; do
	tags=$(grep -ohE "(^|[[:space:]\"'=:-])$img:[0-9v][A-Za-z0-9_-]*\.[A-Za-z0-9._-]*" "${files[@]}" | sed "s|.*$img:||" | sort -u)
	(($(wc -l <<<"$tags") <= 1)) || { echo "tag diversi per $img: $(echo $tags)"; rc=1; }
done
((rc == 0)) && echo "copie allineate"
exit "$rc"
