# Eval harness (P6)

Proves the pipeline works against labeled ground truth.

- `ground_truth.yaml` — labeled attacks (technique, target, time window, expected
  verdict/severity), written by the P1 attack runner.
- `score.py` — computes:
  - **Detection coverage** — % of attacks that produced ≥1 Wazuh alert in window (+90s buffer)
  - **MTTR** — mean attack-start → first-alert latency
  - **AI triage accuracy** — precision / recall / F1 of the AI verdict vs. ground truth

```bash
python3 score.py                 # detection coverage + MTTR (no LLM needed)
python3 score.py --save-triage   # also call the AI service and score triage accuracy
```

Latest baseline: **100% detection coverage (6/6)**, MTTR ~3s.
