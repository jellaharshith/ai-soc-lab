#!/usr/bin/env bash
set -e
MANAGER="${WAZUH_MANAGER:-wazuh.manager}"

# Add /var/log/auth.log to Wazuh agent log collection (idempotent)
if ! grep -q 'auth.log' /var/ossec/etc/ossec.conf; then
    sed -i 's|</ossec_config>|  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/auth.log</location>\n  </localfile>\n</ossec_config>|' \
        /var/ossec/etc/ossec.conf
fi

sed -i "0,/<address>.*<\/address>/s//<address>${MANAGER}<\/address>/" \
    /var/ossec/etc/ossec.conf || true

# rsyslog needed for sshd auth log → /var/log/auth.log
rsyslogd 2>/dev/null || true
sleep 1

echo "[victim-ssh] enrolling to ${MANAGER}"
/var/ossec/bin/wazuh-control start || true

echo "[victim-ssh] starting sshd"
exec /usr/sbin/sshd -D   # no -e: use syslog so auth events reach /var/log/auth.log
