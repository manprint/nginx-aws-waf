#!/usr/bin/env bash
# Approssima le liste IP (non pubbliche) dei rule group AWS con feed open.
# Output: data/ip-reputation/<lista>.txt, un IP/CIDR per riga (formato @ipMatchFromFile).
#
#   AWSManagedRulesAmazonIpReputationList
#     AWSManagedIPReputationList    <- Spamhaus DROP v4/v6, ET compromised, abuse.ch Feodo
#     AWSManagedReconnaissanceList  <- DShield top blocks, CINS Army
#     AWSManagedIPDDoSList          <- nessun feed pubblico equivalente (file vuoto)
#   AWSManagedRulesAnonymousIpList (non attivo di default su ALB, scaricato per completezza)
#     AnonymousIPList               <- Tor exit nodes
#
# Download e normalizzazione sono in wafctl (internal/lists/fetch.go), gli stessi di `wafctl lists update`.
# Gli indirizzi privati/riservati vengono scartati: non devono mai bloccare il traffico di test locale.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/data/ip-reputation}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
# Una lista con un feed non scaricato resta com'era (exit 1 alla fine).
rc=0; go -C "$ROOT/wafctl" run ./cmd/wafctl lists fetch --out "$OUT" || rc=$?

# Lista manuale per i test (versionata, non sovrascritta).
[ -f "$OUT/custom-test.txt" ] || cat > "$OUT/custom-test.txt" <<'EOT'
# IP aggiunti a mano per testare le regole di reputazione (trattati come AWSManagedIPReputationList).
# Esempio: rete di documentazione TEST-NET-3, usabile con X-Forwarded-For nei test.
203.0.113.0/24
EOT
exit "$rc"
