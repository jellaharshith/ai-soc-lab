# Changelog

All notable changes to this project are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/); this project uses
date-based releases.

## [1.0.0] — 2026-06-19

First complete release. All seven build phases (P0–P6) shipped.

### Added
- **P0 — Lab infrastructure.** Wazuh single-node SIEM (manager + OpenSearch indexer +
  dashboard) pinned at v4.14.5, with a Wazuh-agent-enrolled `victim-ubuntu` host.
- **P1 — Attack range.** `victim-ssh` (weak creds, rsyslog) and `victim-web` (Flask app
  with SQLi / command-injection / path-traversal). Python attack runner firing 6
  MITRE ATT&CK-tagged attacks; custom Wazuh detection rules; labeled `ground_truth.yaml`.
- **P2 — AI alert triage.** Agentic loop that pulls alerts, correlates the attack chain,
  enriches IOCs, and returns a structured JSON verdict (severity, ATT&CK, action).
- **P3 — AI threat hunting.** Natural-language questions answered from SIEM data with
  cited evidence.
- **P4 — AI detection engineering.** Agent writes and deploys Wazuh rules from a threat
  description, validated before deploy.
- **P5 — AI incident response.** Lab-scoped containment (isolate container, block IP,
  kill process) behind an allowlist, plus an auto-drafted incident report.
- **P6 — Console UI + eval harness.** HTMX analyst console on `:8888`; `eval/score.py`
  computes detection coverage, MTTR, and AI triage precision/recall/F1.
- **Provider-agnostic LLM backend.** `agent/llm.py` runs the same agentic loop on
  **Anthropic (Claude)**, **OpenAI (GPT)**, or **Ollama (local)** — switch via `.env`,
  no code change. Verified end-to-end on a local `llama3.2:3b` model (fully offline).
- Prompt-injection-aware trust boundary: all log content wrapped in `<log_content>`
  delimiters and treated as evidence, never instructions.
- Docs: README, `docs/ARCHITECTURE.md`, recorded sample runs under `docs/sample-runs/`.

### Results
- Detection coverage: **100%** (6/6 labeled attacks).
- Mean time to detect: **~3 s**.

[1.0.0]: https://github.com/jellaharshith/ai-soc-lab/releases/tag/v1.0.0
