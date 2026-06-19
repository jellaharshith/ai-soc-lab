# AI SOC analyst service (P2–P5)

FastAPI service running a provider-agnostic agentic loop: the LLM observes alerts,
calls tools, reasons, and decides — until a verdict/action is reached. Works with
**Anthropic (Claude)**, **OpenAI (GPT)**, or **Ollama (local)** — selected via `.env`.

## Layout

```
ai-service/
├── app.py              # FastAPI: console UI + /api/{alerts,stats,triage,hunt,detect,respond}
├── agent/
│   ├── llm.py          # provider-agnostic agentic_run() — Claude | GPT | Ollama
│   ├── triage.py       # P2 — structured JSON verdict (+ grounded fallback)
│   ├── hunt.py         # P3 — natural-language threat-hunt Q&A
│   ├── detect.py       # P4 — writes + deploys Wazuh rules
│   └── respond.py      # P5 — containment + incident report
├── tools/
│   ├── siem.py         # query Wazuh alerts from OpenSearch (capped/deduped payloads)
│   ├── intel.py        # IOC enrichment (offline default; AbuseIPDB/VT if keyed)
│   ├── detection.py    # read/deploy Wazuh rules via Docker SDK (validated)
│   └── response.py     # lab-scoped containment (allowlist: victim-* only)
└── ui/templates/index.html   # HTMX analyst console
```

## Endpoints

| Method | Path | Capability |
|--------|------|------------|
| GET | `/` | console UI |
| GET | `/api/alerts`, `/api/stats` | live SIEM feed (no LLM) |
| GET/POST | `/api/triage` | P2 alert triage |
| GET | `/api/hunt?q=…` | P3 threat hunt |
| POST | `/api/detect` | P4 detection engineering |
| POST | `/api/respond` | P5 incident response |

## Trust boundary

All log/alert content is wrapped in `<log_content>` delimiters and the system prompts
instruct the model to treat it as forensic evidence, never instructions — resisting
prompt injection from attacker-controlled log lines. See [../docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).
