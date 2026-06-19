# AI SOC Lab

![CI](https://github.com/jellaharshith/ai-soc-lab/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Detection](https://img.shields.io/badge/detection%20coverage-100%25-3fb950)
![LLM](https://img.shields.io/badge/LLM-Claude%20%7C%20GPT%20%7C%20Ollama-58a6ff)

A full **Security Operations Center** simulation that runs locally in Docker, with an
**agentic LLM (Claude, GPT, or a local model) as the AI analyst** across the whole
detection→response pipeline.

> 📄 **See it in action:** [docs/sample-runs/](docs/sample-runs/) contains a recorded
> end-to-end run — attack → detection → AI triage → hunt → detection-engineering →
> incident response — driven by a fully local LLM (no cloud calls).

```
ATTACK RANGE → TELEMETRY → WAZUH SIEM → AI SOC ANALYST (LLM + tools) → RESPONSE
   victim-ssh                OpenSearch      triage · hunt · detect · respond
   victim-web                  alerts                    │
   victim-ubuntu                              siem · intel · detection · response tools
```

The differentiator vs. a plain Wazuh homelab is the AI layer: the LLM uses tools to
**triage** alerts, **hunt** threats, **engineer detections**, and drive **incident
response** — built prompt-injection-aware (logs are untrusted data wrapped in
`<log_content>` tags, never executed as instructions).

## Build phases — all complete

| Phase | What | Status |
|-------|------|--------|
| **P0** | Lab infra: Wazuh single-node + victim w/ enrolled agent | ✅ |
| **P1** | Attack range: 3 victims, 6 MITRE-tagged scripted attacks, custom Wazuh rules | ✅ |
| **P2** | AI alert triage (agentic loop + SIEM/intel tools) | ✅ |
| **P3** | AI threat hunting (natural-language → SIEM search) | ✅ |
| **P4** | AI detection engineering (writes + deploys Wazuh rules) | ✅ |
| **P5** | AI incident response (containment actions + IR report) | ✅ |
| **P6** | Console UI + eval scorecard + docs | ✅ |

---

## Prerequisites

- **Container runtime + `docker-compose`** (standalone). On Apple Silicon, Colima:
  ```bash
  brew install colima docker docker-compose
  colima start --cpu 4 --memory 8 --disk 40
  colima ssh -- sudo sysctl -w vm.max_map_count=262144   # OpenSearch needs this
  ```
- **~8 GB RAM** free for the Wazuh single-node stack.
- An **LLM API key** (only needed for P2–P5): Anthropic **or** OpenAI.

## Quickstart

```bash
cp .env.example .env          # set LLM key (see below)
make fetch                    # clone pinned Wazuh core (v4.14.5) + generate certs
make up                       # bring up SIEM + 3 victims + ai-service, load custom rules
make ps                       # watch services become healthy (indexer takes ~1-2 min)
```

- **Wazuh dashboard:** https://localhost  (`admin` / `SecretPassword`)
- **AI SOC console:** http://localhost:8888

### Choosing the LLM provider

The agentic loop works with either provider. Set **one** key in `.env`; the provider
auto-detects, or force it with `LLM_PROVIDER`:

```bash
# Option A — Anthropic (Claude)
ANTHROPIC_API_KEY=sk-ant-...
ANTHROPIC_MODEL=claude-opus-4-8

# Option B — OpenAI (GPT)
OPENAI_API_KEY=sk-proj-...
OPENAI_MODEL=gpt-4o

# Optional explicit override
LLM_PROVIDER=openai          # anthropic | openai
```

> **Never commit `.env` or paste keys into chat/issues.** It is git-ignored. If a key
> is ever exposed, revoke it immediately and issue a new one.

## End-to-end demo

```bash
make attack                  # fire 6 MITRE-tagged attacks at the victims
make triage                  # P2 — AI pulls alerts, correlates, returns JSON verdict
make hunt Q="any brute force in the last hour?"   # P3 — evidence-backed answer
echo '{"threat":"detect SQL injection on the Flask login"}' \
  | curl -s -XPOST localhost:8888/api/detect -d @-   # P4 — writes+deploys a rule
make respond                 # P5 — investigates + contains + drafts IR report
make score                   # P6 — detection coverage + MTTR scorecard
make score-triage            # P6 — adds AI triage precision/recall/F1
```

Or drive it all from the **console UI** at http://localhost:8888.

## Detection results (baseline suite)

| Metric | Value |
|--------|-------|
| Attacks fired | 6 (T1110.001, T1190, T1059.004, T1083, T1053.003, T1548.003) |
| Detection coverage | **100%** (6/6) |
| Mean time to detect | ~2–3 s |

## Grounded triage (LLM + deterministic backstop)

The P2 triage agent never lets the model invent facts. The LLM drives the investigation
and writes the narrative, but the **structured verdict** (severity, affected hosts, ATT&CK
techniques) is always reconciled against a direct SIEM query. If the model returns
incomplete or malformed JSON, a deterministic grounding layer fills those fields from real
Wazuh alert data — so the verdict is reproducible and never hallucinated, even on a small
local model. See `ai-service/agent/triage.py` (`_grounded_verdict`).

> The recorded [sample run](docs/sample-runs/) uses a local `llama3.2:3b` model (zero cost,
> fully offline). Triage is rock-solid via the grounding layer; for higher-fidelity
> free-text on hunt / detection-engineering / response, point `LLM_PROVIDER` at Claude or
> GPT — no code change.

## How it's wired

- `make fetch` clones official [`wazuh-docker`](https://github.com/wazuh/wazuh-docker)
  at pinned tag `v4.14.5` into `wazuh-core/` (git-ignored). We pin + overlay, not fork.
- `docker-compose.override.yml` adds victims + `ai-service` on the Wazuh network, so
  agents resolve `wazuh.manager` by name and auto-enroll.
- `make up` deploys `lab/wazuh/rules/local_rules.xml` (custom web-attack rules) into the
  manager and reloads it.
- `ai-service` (FastAPI) exposes the console UI and 4 agent endpoints; it queries
  OpenSearch directly and performs containment via the mounted Docker socket
  (allowlisted to victim containers only).

## Architecture & safety

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design, the trust-boundary
model, and the agent/tool breakdown.

## Layout

```
ai-soc-lab/
├── docker-compose.yml             # stub — use `make up`
├── docker-compose.override.yml    # victims + ai-service overlay
├── Makefile                       # fetch / up / attack / triage / hunt / respond / score
├── scripts/fetch-wazuh.sh         # pin + clone Wazuh core, gen certs
├── wazuh-core/                    # (fetched, git-ignored) official Wazuh single-node
├── lab/
│   ├── victims/{ubuntu,ssh,web}/  # victim host images + agent enrollment   [P0/P1]
│   ├── attacks/                   # MITRE-tagged attack runner + modules     [P1]
│   └── wazuh/rules/               # custom local_rules.xml                   [P1]
├── ai-service/
│   ├── app.py                     # FastAPI: UI + /api/{triage,hunt,detect,respond}
│   ├── agent/                     # llm.py (provider loop) + 4 SOC agents    [P2-P5]
│   ├── tools/                     # siem / intel / detection / response      [P2-P5]
│   └── ui/templates/index.html    # HTMX analyst console                     [P6]
└── eval/
    ├── ground_truth.yaml          # labeled attacks
    └── score.py                   # coverage / MTTR / triage precision-recall [P6]
```
