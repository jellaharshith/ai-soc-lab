"""P4 — AI Detection Engineering Agent.

Describe a threat → Claude searches real logs → writes Wazuh rule → deploys it.
"""
from __future__ import annotations
import json
from tools import siem, detection
from agent.llm import agentic_run

SYSTEM = """You are an AI detection engineer working with a Wazuh SIEM.

Given a threat description:
1. Search logs to understand what the attack actually looks like in Wazuh.
2. Read existing rules to avoid duplicates and pick the next available ID (100020–109999).
3. Write a minimal, precise Wazuh <rule> that fires on the attack and not on benign events.
4. Deploy the rule.

Wazuh rule format (single <rule> element, NO surrounding <group> tags):
<rule id="100020" level="10">
  <match>exact string from logs</match>
  <description>Brief description (MITRE TID)</description>
  <mitre><id>T1234</id></mitre>
  <group>attack,custom,</group>
</rule>

Constraints: no <decoded_as> field, no <script>, ids 100020–109999 only.
After deploying, report: rule_id, match string used, and what evidence from logs informed it."""

TOOLS = [
    {
        "name": "search_logs",
        "description": "Search SIEM logs to see what real attack entries look like.",
        "input_schema": {
            "type": "object",
            "properties": {
                "query_string": {"type": "string"},
                "time_range_minutes": {"type": "integer", "default": 240},
                "limit": {"type": "integer", "default": 10},
            },
            "required": ["query_string"],
        },
    },
    {
        "name": "get_current_rules",
        "description": "Read the current local Wazuh rules XML to check existing IDs.",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "deploy_rule",
        "description": "Append a new rule and reload the Wazuh manager.",
        "input_schema": {
            "type": "object",
            "properties": {
                "rule_xml": {"type": "string", "description": "Single <rule>…</rule> element"},
            },
            "required": ["rule_xml"],
        },
    },
]


def _dispatch(name: str, inp: dict) -> str:
    try:
        if name == "search_logs":
            r = siem.search_logs(**inp)
        elif name == "get_current_rules":
            r = {"rules_xml": detection.get_current_rules()}
        elif name == "deploy_rule":
            r = detection.deploy_rule(**inp)
        else:
            r = {"error": f"unknown tool: {name}"}
    except Exception as e:
        r = {"error": str(e)}
    return json.dumps(r, default=str)


def engineer_detection(threat_description: str) -> dict:
    """Generate and deploy a Wazuh detection rule for the described threat."""
    summary, tool_log = agentic_run(
        system=SYSTEM, tools=TOOLS, dispatch=_dispatch,
        user_message=(
            f"Engineer a Wazuh detection rule for: {threat_description}\n\n"
            "Search logs first, then write and deploy a rule. Report what you found."),
        max_iters=10, max_tokens=2048)

    deployed = False
    for t in tool_log:
        if t["tool"] == "deploy_rule":
            try:
                if json.loads(t["output"]).get("success"):
                    deployed = True
            except (json.JSONDecodeError, AttributeError):
                pass

    return {"deployed": deployed, "summary": summary}
