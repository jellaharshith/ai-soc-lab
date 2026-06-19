FROM ubuntu:22.04

ARG WAZUH_TAG=v4.14.5
RUN WAZUH_VERSION="$(echo "${WAZUH_TAG}" | sed 's/^v//')" && \
    echo "WAZUH_VERSION=${WAZUH_VERSION}" > /etc/wazuh-version

ENV DEBIAN_FRONTEND=noninteractive
ENV WAZUH_MANAGER=wazuh.manager

RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server rsyslog curl gnupg ca-certificates procps cron sudo \
    && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
        | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import \
    && chmod 644 /usr/share/keyrings/wazuh.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
        > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update \
    && WAZUH_VERSION="$(. /etc/wazuh-version; echo "$WAZUH_VERSION")" \
    && apt-get install -y "wazuh-agent=${WAZUH_VERSION}-1" \
    && rm -rf /var/lib/apt/lists/*

# Weak credentials — intentional for brute-force simulation
RUN useradd -m -s /bin/bash victim \
    && echo "victim:Password123!" | chpasswd \
    && echo "root:toor" | chpasswd \
    && mkdir -p /run/sshd

COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
