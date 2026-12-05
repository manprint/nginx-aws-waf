#!/bin/sh
# Avvio di Grafana: copia il provisioning (montato in sola lettura) in /var/lib/grafana/provisioning e
# aggiunge il contact point Telegram se ALERT_TELEGRAM_BOT_TOKEN e ALERT_TELEGRAM_CHAT_ID sono impostati.
set -eu
P=/var/lib/grafana/provisioning
S=/var/lib/grafana/.waf-telegram
rm -rf "$P"
cp -R /etc/grafana/provisioning "$P"
mkdir -p "$P/plugins"
if [ -n "${ALERT_TELEGRAM_BOT_TOKEN:-}" ] && [ -n "${ALERT_TELEGRAM_CHAT_ID:-}" ]; then
  cp /etc/waf-grafana/telegram-on.yaml "$P/alerting/telegram.yaml"
  touch "$S"
elif [ -e "$S" ]; then
  cp /etc/waf-grafana/telegram-off.yaml "$P/alerting/telegram.yaml"
  rm -f "$S"
fi
export GF_PATHS_PROVISIONING="$P"
exec /run.sh "$@"
