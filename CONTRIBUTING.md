# Contributing

Thanks for your interest in the AI SOC Lab. This is a portfolio / educational project,
but contributions that extend the attack range, detections, or AI agents are welcome.

## Ground rules

- **Never commit secrets.** `.env` is git-ignored. API keys, TLS certs, and the fetched
  `wazuh-core/` stay out of the repo. Run `git status` before every commit.
- **The lab is self-contained.** Attacks and containment actions target only the lab's
  own victim containers (`victim-*`). Nothing in this repo should touch hosts, networks,
  or services outside the Docker network.
- **Logs are untrusted input.** Any new AI agent must wrap log/alert content in
  `<log_content>` delimiters and treat it as evidence, never as instructions. See the
  trust-boundary section in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Dev setup

```bash
brew install colima docker docker-compose
colima start --cpu 4 --memory 8 --disk 40
colima ssh -- sudo sysctl -w vm.max_map_count=262144
cp .env.example .env        # add an LLM key, or use a local Ollama (see README)
make fetch && make up
make attack                 # fire the baseline suite
make score                  # detection coverage + MTTR
```

## Adding an attack

1. Drop a module in `lab/attacks/modules/` exposing a `run()` (or `run_*()`) function.
2. Register it in a suite in `lab/attacks/run.py` with its `(id, fn, technique, target, severity)`.
3. If it needs a new detection, add a rule to `lab/wazuh/rules/local_rules.xml`
   (ids `100010`–`109999`) or let the P4 agent author one.
4. Run `make attack && make score` and confirm it's detected.

## Adding an AI capability

Agents live in `ai-service/agent/`. Each defines a `SYSTEM` prompt, a `TOOLS` list (in
Anthropic schema), and a `_dispatch()` — then calls `agent.llm.agentic_run()`, which is
provider-agnostic (Anthropic / OpenAI / Ollama). Add new tools to `ai-service/tools/`.

## Code style

Match the surrounding code. Keep modules small and single-purpose. Tools return plain
JSON-serializable dicts. No new dependencies without a clear reason.

## Commit messages

Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `chore:`).
