#!/usr/bin/env bash
set -e
MANAGER="${WAZUH_MANAGER:-wazuh.manager}"

# Add /var/log/syslog to Wazuh agent log collection (idempotent)
if ! grep -q '/var/log/syslog' /var/ossec/etc/ossec.conf; then
    sed -i 's|</ossec_config>|  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/syslog</location>\n  </localfile>\n</ossec_config>|' \
        /var/ossec/etc/ossec.conf
fi

sed -i "0,/<address>.*<\/address>/s//<address>${MANAGER}<\/address>/" \
    /var/ossec/etc/ossec.conf || true

echo "[victim-web] enrolling to ${MANAGER}"
/var/ossec/bin/wazuh-control start || true

# rsyslog forwards syslog → Wazuh reads /var/log/syslog
rsyslogd || true

echo "[victim-web] starting Flask vulnerable app"
exec python3 /app/app.py
