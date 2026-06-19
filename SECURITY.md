# Security Policy

## This is a deliberately vulnerable lab

The AI SOC Lab **intentionally** ships insecure components for training and detection:

- `victim-web` has unsanitized SQL, `shell=True` command execution, and arbitrary file
  reads — by design, to generate realistic attack telemetry.
- `victim-ssh` uses weak, well-known credentials.
- These are **not vulnerabilities to report** — they are the targets.

**Never expose this lab to the public internet or run it on a production network.**
It is meant to run locally inside an isolated Docker network.

## Reporting a real issue

If you find a genuine security problem in the *tooling* (e.g. the AI service or response
allowlist could act outside the lab network, a secret could leak into git, a
prompt-injection bypass in an agent), please open a private report:

- Use GitHub's **"Report a vulnerability"** (Security tab → Advisories), or
- Email the maintainer listed on the GitHub profile.

Please do not file public issues for tooling security problems until they're addressed.

## Design safeguards

- **Containment allowlist** — response actions only touch `victim-ubuntu`, `victim-ssh`,
  `victim-web`; never the Wazuh containers or the host.
- **Trust boundary** — log/alert content is wrapped in `<log_content>` delimiters and
  treated as evidence, never as instructions, to resist prompt injection from attacker-
  controlled log lines.
- **Secrets** — API keys live only in `.env` (git-ignored). CI fails if any `.env`/key
  file is ever tracked.
