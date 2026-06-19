"""SIEM tool — query Wazuh alerts from OpenSearch."""
import os
from datetime import datetime, timedelta, timezone

import httpx

OPENSEARCH_URL = os.getenv("OPENSEARCH_URL", "https://localhost:9200")
OPENSEARCH_USER = os.getenv("OPENSEARCH_USER", "admin")
OPENSEARCH_PASS = os.getenv("OPENSEARCH_PASS", "SecretPassword")

# Hard caps keep tool payloads small so local/small models stay fast and on-context.
# Tune down further (e.g. MAX_RESULTS=8, LOG_CHARS=120) on very RAM-constrained hosts.
MAX_RESULTS = int(os.getenv("SIEM_MAX_RESULTS", "15"))
LOG_CHARS = int(os.getenv("SIEM_LOG_CHARS", "180"))


def _client() -> httpx.Client:
    return httpx.Client(verify=False, auth=(OPENSEARCH_USER, OPENSEARCH_PASS), timeout=15)


def _cap(limit: int) -> int:
    return max(1, min(int(limit), MAX_RESULTS))


def _since(minutes: int) -> str:
    # Small/local models often return numeric tool args as strings — coerce defensively.
    try:
        minutes = int(minutes)
    except (TypeError, ValueError):
        minutes = 60
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def search_alerts(time_range_minutes: int = 60, min_level: int = 5, limit: int = 50) -> dict:
    """Return recent Wazuh alerts filtered by level (deduped by rule+agent)."""
    query = {
        "size": _cap(limit) * 4,  # over-fetch then dedupe; final list capped to _cap(limit)
        "sort": [{"timestamp": "desc"}],
        "query": {"bool": {"must": [
            {"range": {"timestamp": {"gte": _since(time_range_minutes)}}},
            {"range": {"rule.level": {"gte": min_level}}},
        ]}},
    }
    with _client() as c:
        r = c.post(f"{OPENSEARCH_URL}/wazuh-alerts-*/_search", json=query)
        r.raise_for_status()
    data = r.json()
    hits = data["hits"]["hits"]
    alerts, seen = [], {}
    for h in hits:
        s = h["_source"]
        rid = s.get("rule", {}).get("id", "")
        agent = s.get("agent", {}).get("name", "")
        key = (rid, agent)
        if key in seen:
            seen[key]["count"] += 1
            continue
        entry = {
            "timestamp": s.get("timestamp", "")[:19],
            "rule_id": rid,
            "rule_level": s.get("rule", {}).get("level", 0),
            "rule_description": s.get("rule", {}).get("description", ""),
            "mitre": s.get("rule", {}).get("mitre", {}),
            "agent_name": agent,
            "src_ip": s.get("data", {}).get("srcip", "") or s.get("data", {}).get("src_ip", ""),
            "full_log": s.get("full_log", "")[:LOG_CHARS],
            "count": 1,
        }
        seen[key] = entry
        alerts.append(entry)
        if len(alerts) >= _cap(limit):
            break
    return {
        "total": data["hits"]["total"]["value"],
        "time_range_minutes": time_range_minutes,
        "distinct_returned": len(alerts),
        "alerts": alerts,
    }


def get_alert_timeline(agent_name: str, time_range_minutes: int = 60) -> dict:
    """Chronological alert timeline for one agent (consecutive duplicates collapsed)."""
    query = {
        "size": 60,
        "sort": [{"timestamp": "asc"}],
        "query": {"bool": {"must": [
            {"range": {"timestamp": {"gte": _since(time_range_minutes)}}},
            {"term": {"agent.name": agent_name}},
        ]}},
    }
    with _client() as c:
        r = c.post(f"{OPENSEARCH_URL}/wazuh-alerts-*/_search", json=query)
        r.raise_for_status()
    data = r.json()
    timeline, last_rid = [], None
    for h in data["hits"]["hits"]:
        s = h["_source"]
        rid = s.get("rule", {}).get("id", "")
        if rid == last_rid and timeline:
            timeline[-1]["count"] += 1
            continue
        last_rid = rid
        timeline.append({
            "timestamp": s.get("timestamp", "")[:19],
            "rule_id": rid,
            "level": s.get("rule", {}).get("level", 0),
            "description": s.get("rule", {}).get("description", ""),
            "mitre": s.get("rule", {}).get("mitre", {}),
            "log": s.get("full_log", "")[:LOG_CHARS],
            "count": 1,
        })
        if len(timeline) >= MAX_RESULTS:
            break
    return {
        "agent": agent_name,
        "total": data["hits"]["total"]["value"],
        "timeline": timeline,
    }


def search_logs(query_string: str, time_range_minutes: int = 120, limit: int = 20) -> dict:
    """Full-text search across alerts (for threat hunting)."""
    query = {
        "size": _cap(limit),
        "sort": [{"timestamp": "desc"}],
        "query": {"bool": {"must": [
            {"range": {"timestamp": {"gte": _since(time_range_minutes)}}},
            {"query_string": {
                "query": query_string,
                "fields": ["full_log", "rule.description", "agent.name"],
                "default_operator": "AND",
            }},
        ]}},
    }
    with _client() as c:
        r = c.post(f"{OPENSEARCH_URL}/wazuh-alerts-*/_search", json=query)
        r.raise_for_status()
    data = r.json()
    return {
        "query": query_string,
        "total": data["hits"]["total"]["value"],
        "results": [{
            "timestamp": h["_source"].get("timestamp", "")[:19],
            "agent": h["_source"].get("agent", {}).get("name", ""),
            "rule_id": h["_source"].get("rule", {}).get("id", ""),
            "level": h["_source"].get("rule", {}).get("level", 0),
            "description": h["_source"].get("rule", {}).get("description", ""),
            "log": h["_source"].get("full_log", "")[:LOG_CHARS],
        } for h in data["hits"]["hits"]],
    }


def get_stats(time_range_minutes: int = 60) -> dict:
    """Alert counts by agent, level, and rule."""
    query = {
        "size": 0,
        "query": {"range": {"timestamp": {"gte": _since(time_range_minutes)}}},
        "aggs": {
            "by_agent": {"terms": {"field": "agent.name", "size": 10}},
            "by_level": {"terms": {"field": "rule.level", "size": 15}},
            "by_rule": {"terms": {"field": "rule.id", "size": 15}},
        },
    }
    with _client() as c:
        r = c.post(f"{OPENSEARCH_URL}/wazuh-alerts-*/_search", json=query)
        r.raise_for_status()
    data = r.json()
    aggs = data.get("aggregations", {})
    return {
        "time_range_minutes": time_range_minutes,
        "total": data["hits"]["total"]["value"],
        "by_agent": {b["key"]: b["doc_count"] for b in aggs.get("by_agent", {}).get("buckets", [])},
        "by_level": {str(b["key"]): b["doc_count"] for b in aggs.get("by_level", {}).get("buckets", [])},
        "by_rule": {b["key"]: b["doc_count"] for b in aggs.get("by_rule", {}).get("buckets", [])},
    }
