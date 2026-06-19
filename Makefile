SHELL := /bin/bash
LAB_ROOT := $(shell pwd)
WAZUH_COMPOSE := wazuh-core/single-node/docker-compose.yml
# LAB_ROOT is exported so docker-compose.override.yml can reference ${LAB_ROOT} for
# build contexts — avoids the multi-file path-resolution ambiguity in docker-compose.
# --env-file is explicit: docker-compose otherwise looks for .env in the dir of the
# FIRST -f file (wazuh-core/single-node/), so our root .env keys never propagate.
COMPOSE := LAB_ROOT=$(LAB_ROOT) docker-compose --env-file $(LAB_ROOT)/.env -p ai-soc-lab -f $(WAZUH_COMPOSE) -f docker-compose.override.yml

.DEFAULT_GOAL := help

.PHONY: help
help: ## show targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
	  awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

.PHONY: preflight
preflight: ## verify docker-compose and daemon are available
	@command -v docker-compose >/dev/null || { echo "ERROR: docker-compose not found. Install a runtime (see README)."; exit 1; }
	@docker info >/dev/null 2>&1 || { echo "ERROR: docker daemon not running (start Colima / Docker Desktop)."; exit 1; }
	@echo "ok: docker runtime up"

.PHONY: fetch
fetch: preflight ## clone pinned Wazuh core + generate certs
	./scripts/fetch-wazuh.sh

.PHONY: up
up: preflight ## start the full lab (Wazuh core + victim)
	$(COMPOSE) up -d
	@echo "Waiting 15s for Wazuh manager to init..."
	@sleep 15
	@docker cp lab/wazuh/rules/local_rules.xml ai-soc-lab-wazuh.manager-1:/var/ossec/etc/rules/local_rules.xml 2>/dev/null && \
	  docker exec ai-soc-lab-wazuh.manager-1 /var/ossec/bin/wazuh-control restart >/dev/null 2>&1 && \
	  echo "ok: custom rules loaded" || echo "warn: custom rules not deployed (manager may need more time)"
	@echo "Dashboard: https://localhost  (admin / SecretPassword)"

.PHONY: ps
ps: ## show service status
	$(COMPOSE) ps

.PHONY: logs
logs: ## tail all logs
	$(COMPOSE) logs -f --tail=100

.PHONY: agent
agent: ## tail the victim agent log
	$(COMPOSE) logs -f --tail=100 victim-ubuntu

.PHONY: down
down: ## stop (keep data)
	$(COMPOSE) down

.PHONY: attack
attack: ## run baseline attack suite against victim containers
	.venv/bin/python3 lab/attacks/run.py --suite baseline

.PHONY: triage
triage: ## run AI triage (requires ai-service running)
	curl -s http://localhost:8888/api/triage?minutes=60 | python3 -m json.tool

.PHONY: hunt
hunt: ## ask a threat hunt question (usage: make hunt Q="any brute force?")
	@curl -sG http://localhost:8888/api/hunt --data-urlencode "q=$(Q)" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('answer',''))"

.PHONY: respond
respond: ## run AI incident response
	curl -s -X POST http://localhost:8888/api/respond?minutes=60 | python3 -m json.tool

.PHONY: score
score: ## run eval harness (detection coverage + MTTR)
	.venv/bin/python3 eval/score.py

.PHONY: score-triage
score-triage: ## run eval harness including AI triage accuracy (calls AI service)
	.venv/bin/python3 eval/score.py --save-triage

.PHONY: purge-agents
purge-agents: ## delete disconnected/duplicate Wazuh agent registrations (run before rebuilding victims)
	@TOKEN=$$(curl -sk -u 'wazuh-wui:MyS3cr37P450r.*-' -X POST \
	  'https://localhost:55000/security/user/authenticate?raw=true') && \
	IDS=$$(curl -sk -H "Authorization: Bearer $$TOKEN" \
	  'https://localhost:55000/agents?status=disconnected,never_connected' \
	  | python3 -c "import sys,json; d=json.load(sys.stdin); ids=[a['id'] for a in d['data']['affected_items'] if a['id']!='000']; print(','.join(ids))") && \
	if [ -n "$$IDS" ]; then \
	  curl -sk -H "Authorization: Bearer $$TOKEN" -X DELETE \
	    "https://localhost:55000/agents?agents_list=$$IDS&status=all&older_than=0s" | \
	    python3 -c "import sys,json; print(json.load(sys.stdin)['message'])"; \
	else echo "no stale agents"; fi

.PHONY: clean
clean: ## stop + remove volumes (full reset)
	$(COMPOSE) down -v
