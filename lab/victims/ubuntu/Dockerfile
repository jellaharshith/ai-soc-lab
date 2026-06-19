# Victim host: Ubuntu running the Wazuh agent, auto-enrolling to wazuh.manager.
FROM ubuntu:22.04

ARG WAZUH_TAG=v4.14.5
# strip leading "v" -> package version (e.g. 4.14.5)
RUN WAZUH_VERSION="$(echo "${WAZUH_TAG}" | sed 's/^v//')" && \
    echo "WAZUH_VERSION=${WAZUH_VERSION}" > /etc/wazuh-version

ENV DEBIAN_FRONTEND=noninteractive
# WAZUH_MANAGER is read by the agent's postinstall to write ossec.conf
ENV WAZUH_MANAGER="wazuh.manager"

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl gnupg lsb-release ca-certificates procps \
    && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
        | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import \
    && chmod 644 /usr/share/keyrings/wazuh.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
        > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update \
    && WAZUH_VERSION="$(. /etc/wazuh-version; echo "$WAZUH_VERSION")" \
    && apt-get install -y "wazuh-agent=${WAZUH_VERSION}-1" \
    && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
