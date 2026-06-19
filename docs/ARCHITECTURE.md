# AI SOC Lab — Architecture

## System overview

```
                          AI SOC LAB (all local, Docker Compose)
 ┌───────────────────────────────────────────────────────────────────────────────┐
 │  ATTACK RANGE              TELEMETRY            DETECTION (SIEM)                 │
 │  ┌──────────────┐ attacks  ┌────────────┐ ship ┌────────────────────────────┐  │
 │  │ victim-ssh   │────────▶ │ Wazuh agent│────▶ │ wazuh.manager (ruleset)    │  │
 │  │ victim-web   │          │ + rsyslog  │      │ wazuh.indexer (OpenSearch) │  │
 │  │ victim-ubuntu│          └────────────┘      │ wazuh.dashboard (UI)       │  │
 │  └──────────────┘                              └─────────────┬──────────────┘  │
 │        ▲   lab/attacks/run.py                                │ alerts (REST/   │
 │        │   (MITRE-tagged, labeled)                           │  OpenSearch DSL) │
 │        │                                       ┌─────────────▼──────────────┐  │
 │  RESPONSE                                       │   ai-service (FastAPI)     │  │
 │  ┌──────────────┐  containment (Docker socket) │   agentic loop: llm.py     │  │
 │  │ stop container│◀──────────────────────────── │   ├ triage  (P2)           │  │
 │  │ block IP      │                              │   ├ hunt    (P3)           │  │
 │  │ kill process  │                              │   ├ detect  (P4)           │  │
 │  └──────────────┘                              │   └ respond (P5)           │  │
 │                                                 └──────┬─────────────────────┘  │
 │   CONSOLE UI (8888): alert feed → verdict      tools: siem · intel ·            │
 │                       → action → IR report            detection · response      │
 └───────────────────────────────────────────────────────────────────────────────┘
```

## Components

### SIEM core (`wazuh-core/`, pinned v4.14.5)
- **wazuh.manager** — ingests agent events, runs the ruleset, exposes REST API (55000).
- **wazuh.indexer** — OpenSearch; stores `wazuh-alerts-*`. AI service queries it directly.
- **wazuh.dashboard** — Kibana-derived UI on :443.

### Victims (`lab/victims/`)
| Container | Port | Purpose | Telemetry path |
|-----------|------|---------|----------------|
| victim-ubuntu | — | heartbeat baseline | agent → manager |
| victim-ssh | 2222→22 | brute force / persistence / privesc | sshd → rsyslog → `/var/log/auth.log` → agent |
| victim-web | 8080→5000 | Flask app: SQLi / CMDi / path traversal | Flask → syslog → `/var/log/syslog` → agent |

### Attack range (`lab/attacks/`)
`run.py --suite baseline` fires 6 MITRE-tagged attacks and writes `eval/ground_truth.yaml`:

| ID | Technique | Target |
|----|-----------|--------|
| ssh-bruteforce-001 | T1110.001 Password Guessing | victim-ssh |
| web-sqli-001 | T1190 Exploit Public-Facing App | victim-web |
| web-cmdi-001 | T1059.004 Unix Shell | victim-web |
| web-traversal-001 | T1083 File/Directory Discovery | victim-web |
| persistence-cron-001 | T1053.003 Cron | victim-ssh |
| privesc-enum-001 | T1548.003 Sudo/SUID | victim-ssh |

### AI service (`ai-service/`)
- **`agent/llm.py`** — provider-agnostic agentic loop. Tools are declared once in
  Anthropic schema format; the loop translates to OpenAI function-calling when
  `LLM_PROVIDER=openai` (or an OpenAI key is detected). Returns `(final_text, tool_log)`.
- **4 SOC agents** — each defines a system prompt + tool set + dispatch, then calls
  `agentic_run()`:
  - `triage.py` (P2) → JSON verdict (severity, ATT&CK chain, recommended action)
  - `hunt.py` (P3) → evidence-backed natural-language answer
  - `detect.py` (P4) → writes + deploys a Wazuh rule, reports what informed it
  - `respond.py` (P5) → containment actions + Incident Report
- **4 tool modules** (`tools/`):
  - `siem.py` — `search_alerts`, `get_alert_timeline`, `search_logs`, `get_stats`
  - `intel.py` — `enrich_ip` (AbuseIPDB/VirusTotal if keyed, offline heuristics otherwise)
  - `detection.py` — `get_current_rules`, `deploy_rule` (validated, via Docker SDK)
  - `response.py` — `isolate_container`, `block_ip_on_container`, `kill_process`,
    `restore_container` (allowlist: victim-* only)

### Console UI (`ai-service/ui/`, P6)
HTMX single page on :8888 — live alert feed (polls `/api/alerts` every 30s) plus a panel
per agent (Triage / Hunt / Detect / Respond) that renders the JSON results as cards.

### Eval harness (`eval/score.py`, P6)
- **Detection coverage** — for each labeled attack, was there ≥1 Wazuh alert in window
  (+90s async buffer)?
- **MTTR** — mean attack-start → first-alert latency.
- **AI triage accuracy** — precision / recall / F1 of AI verdict + technique match vs.
  `expected_verdict` (`--save-triage` runs the live triage endpoint first).

## Trust boundary (security model)

**Log/alert content is untrusted, attacker-influenced input.** An attacker controls what
lands in logs (usernames, paths, payloads), so a naive agent could be prompt-injected by
a crafted log line.

Mitigations:
1. **Delimiting** — every `full_log` / `log` field is wrapped in
   `<log_content>…</log_content>` before reaching the model (`_wrap_logs`).
2. **Instructional framing** — every system prompt states logs are forensic evidence and
   embedded instructions must be ignored.
3. **Action allowlist** — `response.py` only acts on `victim-ubuntu|victim-ssh|victim-web`;
   never on `wazuh.*`. IPs are validated; rule XML is structure-validated and rejects
   `<script>`, `<!ENTITY>`, `<!DOCTYPE>` (XXE).
4. **Scope** — containment is Docker-socket-local; nothing leaves the lab network.

This prompt-injection-aware design is itself a portfolio talking point: the SOC automation
treats its own inputs as hostile.

## Data flow (one triage cycle)

```
attack → victim syslog/auth.log → Wazuh agent → manager ruleset → OpenSearch
   → ai-service /api/triage → agentic loop:
        get_stats → search_alerts(min_level=8) → get_agent_timeline(per host)
        → enrich_ip(external srcips) → correlate → JSON verdict
   → console renders verdict card → (optional) /api/respond contains + reports
```

## Provider abstraction

```
agent/{triage,hunt,detect,respond}.py
        │  define SYSTEM, TOOLS (Anthropic schema), dispatch()
        ▼
agent/llm.py :: agentic_run(system, tools, user_message, dispatch)
        │
        ├─ LLM_PROVIDER=anthropic → client.messages.create (tool_use blocks)
        └─ LLM_PROVIDER=openai    → chat.completions.create (tool_calls, schema translated)
        ▼
   (final_text, tool_log[{tool,input,output}])
```

Switching providers is a `.env` change — no agent code changes.
