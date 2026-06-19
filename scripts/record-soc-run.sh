#!/usr/bin/env bash
# Record a full end-to-end SOC run to a timestamped markdown transcript.
# Captures: attack execution → detection coverage → AI triage → threat hunt →
# detection engineering → incident response. Produces docs/sample-runs/<ts>.md
#
# Usage: ./scripts/record-soc-run.sh
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

AI_URL="http://localhost:8888"
TS="$(date +%Y%m%d-%H%M%S)"
OUT_DIR="$ROOT/docs/sample-runs"
OUT="$OUT_DIR/$TS.md"
mkdir -p "$OUT_DIR"

PY="$ROOT/.venv/bin/python3"
[ -x "$PY" ] || PY="python3"

log()  { echo "$@" | tee -a "$OUT"; }
hr()   { log ""; log "---"; log ""; }
code() { log '```'"$1"; shift; log "$@"; log '```'; }

PROVIDER="$(grep -E '^LLM_PROVIDER=' .env | cut -d= -f2)"
MODEL="$(grep -E '^OLLAMA_MODEL=' .env | cut -d= -f2)"
[ -z "$PROVIDER" ] && PROVIDER="(auto)"

cat > "$OUT" <<EOF
# AI SOC Lab — Sample Run

**Recorded:** $(date -u '+%Y-%m-%d %H:%M:%S UTC')
**LLM provider:** \`$PROVIDER\` · model \`${MODEL:-n/a}\`
**Pipeline:** scripted attack → Wazuh detection → AI triage → AI hunt → AI detection-engineering → AI incident-response

> Reproduce with \`make attack && ./scripts/record-soc-run.sh\`. This run uses a **local**
> model (\`${MODEL:-llama3.2:3b}\` via Ollama) — no cloud calls, fully offline. Triage uses
> a deterministic grounding layer so the structured verdict is always backed by real SIEM
> data. Point \`LLM_PROVIDER\` at Anthropic/OpenAI for higher-fidelity hunt/detect/respond prose.

EOF

# ----- 1. Attack -----
log "## 1 · Attack execution"
log ""
log "Fire the baseline suite (6 MITRE ATT&CK-tagged attacks) at the victim hosts."
ATTACK_OUT="$($PY lab/attacks/run.py --suite baseline 2>&1 | grep -E '^\[\*\]|\[\+\]|labeled')"
code "" "$ATTACK_OUT"
log ""
log "_Indexing delay — waiting 25s for alerts to land in OpenSearch…_"
sleep 25

# ----- 2. Detection coverage -----
hr
log "## 2 · Detection coverage (Wazuh SIEM)"
log ""
SCORE_OUT="$($PY eval/score.py 2>&1 | sed -n '/Detection Coverage/,/MTTR/p')"
code "" "$SCORE_OUT"

# ----- 3. AI Triage (P2) -----
hr
log "## 3 · AI alert triage (P2)"
log ""
log "The agentic analyst pulls alerts, correlates the attack chain, and returns a structured verdict."
TRIAGE_JSON="$(curl -s --max-time 180 "$AI_URL/api/triage?minutes=60")"
TRIAGE_FMT="$(echo "$TRIAGE_JSON" | $PY -c "
import sys,json
d=json.load(sys.stdin)
print('Incident :', d.get('incident_id'))
print('Verdict  :', d.get('verdict'),'/',d.get('severity'),'(confidence',str(d.get('confidence'))+'%)')
print('Agents   :', ', '.join(d.get('affected_agents') or []))
print('ATT&CK   :', ', '.join(d.get('attack_techniques') or []))
print('Action   :', d.get('recommended_action'))
print('Tools    :', ' -> '.join(t['tool'] for t in d.get('_tool_calls',[])))
print()
print('Summary  :', d.get('summary') or d.get('attack_chain') or '')
" 2>&1)"
code "" "$TRIAGE_FMT"

# ----- 4. AI Threat Hunt (P3) -----
hr
log "## 4 · AI threat hunt (P3)"
log ""
HUNT_Q="Was there an SSH brute-force attack in the last hour? Which host was targeted?"
log "**Analyst question:** _${HUNT_Q}_"
log ""
HUNT_ANS="$(curl -s --max-time 180 -G "$AI_URL/api/hunt" --data-urlencode "q=$HUNT_Q" --data-urlencode 'minutes=60' | $PY -c "import sys,json;d=json.load(sys.stdin);print(d.get('answer') or d.get('error',''))" 2>&1)"
code "" "$HUNT_ANS"

# ----- 5. AI Detection Engineering (P4) -----
hr
log "## 5 · AI detection engineering (P4)"
log ""
DETECT_THREAT="Detect command injection attempts against the Flask /api/ping endpoint"
log "**Threat to cover:** _${DETECT_THREAT}_"
log ""
DETECT_OUT="$(curl -s --max-time 180 -XPOST "$AI_URL/api/detect" -H 'Content-Type: application/json' -d "{\"threat\":\"$DETECT_THREAT\"}" | $PY -c "import sys,json;d=json.load(sys.stdin);print('deployed:',d.get('deployed'));print();print(d.get('summary') or d.get('error',''))" 2>&1)"
code "" "$DETECT_OUT"

# ----- 6. AI Incident Response (P5) -----
hr
log "## 6 · AI incident response (P5)"
log ""
log "The responder investigates, takes lab-scoped containment if warranted, and drafts an IR report."
RESPOND_OUT="$(curl -s --max-time 240 -XPOST "$AI_URL/api/respond?minutes=60" | $PY -c "
import sys,json
d=json.load(sys.stdin)
acts=d.get('actions_taken') or []
if acts:
    print('Containment actions:')
    for a in acts: print(' -', a['action'], a.get('input'), '->', 'ok' if a.get('result',{}).get('success') else 'fail')
else:
    print('Containment actions: none (analyst judged monitoring sufficient)')
print()
print(d.get('report') or d.get('error',''))
" 2>&1)"
code "" "$RESPOND_OUT"

# ----- footer -----
hr
log "## Environment"
log ""
log "- **SIEM:** Wazuh single-node (manager + OpenSearch indexer)"
log "- **Victims:** victim-ubuntu, victim-ssh, victim-web (all Wazuh-agent enrolled)"
log "- **AI analyst:** \`ai-service\` (FastAPI) — provider \`$PROVIDER\`, model \`${MODEL:-n/a}\`"
log "- **Trust boundary:** all log content wrapped in \`<log_content>\` tags, treated as evidence not instructions"
log ""
log "_Generated by \`scripts/record-soc-run.sh\` on $(date -u '+%Y-%m-%d %H:%M:%S UTC')._"

echo ""
echo "[recorded] $OUT"
