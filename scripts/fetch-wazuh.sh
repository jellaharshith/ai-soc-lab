#!/usr/bin/env bash
# Fetch the pinned official Wazuh single-node stack and generate indexer certs.
# Idempotent: safe to re-run. The SIEM core is vendored (git-ignored), not forked.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# load WAZUH_TAG from .env if present
if [[ -f .env ]]; then
  # shellcheck disable=SC1091
  set -a; source .env; set +a
fi
WAZUH_TAG="${WAZUH_TAG:-v4.14.5}"
CORE="$ROOT/wazuh-core"

if [[ ! -d "$CORE/.git" ]]; then
  echo "==> cloning wazuh-docker $WAZUH_TAG"
  git clone --depth 1 --branch "$WAZUH_TAG" \
    https://github.com/wazuh/wazuh-docker.git "$CORE"
else
  echo "==> wazuh-core already present (delete it to re-pin)"
fi

CERTS_DIR="$CORE/single-node/config/wazuh_indexer_ssl_certs"
if [[ ! -d "$CERTS_DIR" || -z "$(ls -A "$CERTS_DIR" 2>/dev/null || true)" ]]; then
  echo "==> generating indexer TLS certs"
  ( cd "$CORE/single-node" && docker-compose -f generate-indexer-certs.yml run --rm generator )
else
  echo "==> certs already generated"
fi

echo "==> Wazuh core $WAZUH_TAG ready. Next: make up"
