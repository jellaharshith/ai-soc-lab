#!/usr/bin/env bash
# Start the Wazuh agent (auto-enrolls to $WAZUH_MANAGER) and emit benign
# telemetry so P0 has visible events in the dashboard.
set -e

MANAGER="${WAZUH_MANAGER:-wazuh.manager}"

# Ensure the manager address is set even if the build-time env was missed.
if [[ -f /var/ossec/etc/ossec.conf ]]; then
  sed -i "0,/<address>.*<\/address>/s//<address>${MANAGER}<\/address>/" \
    /var/ossec/etc/ossec.conf || true
fi

echo "[victim] enrolling to manager: ${MANAGER}"
/var/ossec/bin/wazuh-control start || true

# Benign heartbeat so the agent reports activity every minute.
(
  while true; do
    logger -t ai-soc-lab "heartbeat from victim-ubuntu $(date -u +%FT%TZ)"
    sleep 60
  done
) &

echo "[victim] agent started; tailing ossec.log"
touch /var/ossec/logs/ossec.log
exec tail -F /var/ossec/logs/ossec.log
