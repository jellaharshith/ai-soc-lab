#!/usr/bin/env python3
"""P6 Eval Harness — score detection coverage and AI triage accuracy.

Usage:
    python3 eval/score.py                  # detection coverage only
    python3 eval/score.py --triage         # include AI triage accuracy (needs saved results)
    python3 eval/score.py --save-triage    # run triage via API and save results first
"""
from __future__ import annotations
import argparse, json, sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).parent.parent
GT_FILE = ROOT / "eval" / "ground_truth.yaml"
TRIAGE_FILE = ROOT / "eval" / "triage_results.json"

# OpenSearch connection (same as ai-service defaults)
import os, urllib3
urllib3.disable_warnings()
OPENSEARCH_URL = os.getenv("OPENSEARCH_URL", "https://localhost:9200")
OPENSEARCH_AUTH = ("admin", "SecretPassword")


def _os_search(query: dict) -> dict:
    import httpx
    r = httpx.post(f"{OPENSEARCH_URL}/wazuh-alerts-*/_search",
                   json=query, auth=OPENSEARCH_AUTH, verify=False, timeout=10)
    r.raise_for_status()
    return r.json()


def load_ground_truth() -> list[dict]:
    if not GT_FILE.exists():
        print(f"ERROR: {GT_FILE} not found. Run `make attack` first.")
        sys.exit(1)
    data = yaml.safe_load(GT_FILE.read_text())
    return data.get("attacks", [])


def check_detection(attack: dict) -> bool:
    """Did Wazuh generate any alert within 90s of the attack window?

    Wazuh log processing is async: syslog write → agent poll → manager → OpenSearch
    can add up to 30s of latency. We use a generous post-window buffer.
    """
    start = attack.get("start", "")
    end = attack.get("end", "")
    target = attack.get("target", "")
    if not start or not end:
        return False
    # Add 90s post-window buffer for async alert propagation
    from datetime import datetime, timedelta, timezone
    end_dt = datetime.fromisoformat(end.replace("Z", "+00:00")) + timedelta(seconds=90)
    end_buffered = end_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    query = {
        "size": 1,
        "query": {"bool": {"must": [
            {"range": {"timestamp": {"gte": start, "lte": end_buffered}}},
            {"term": {"agent.name": target}},
        ]}},
    }
    try:
        data = _os_search(query)
        return data["hits"]["total"]["value"] > 0
    except Exception:
        return False


def score_detection(attacks: list[dict]) -> dict:
    """Compute detection coverage: how many attacks generated at least one alert."""
    hits, misses = [], []
    for a in attacks:
        detected = check_detection(a)
        (hits if detected else misses).append(a["id"])
    total = len(attacks)
    dr = len(hits) / total if total else 0
    return {
        "total_attacks": total,
        "detected": len(hits),
        "missed": len(misses),
        "detection_rate": round(dr * 100, 1),
        "detected_ids": hits,
        "missed_ids": misses,
    }


def score_triage(attacks: list[dict], triage_results: dict) -> dict:
    """Compare AI triage verdict to ground truth expected_verdict."""
    tp = fp = fn = tn = 0
    details = []
    for a in attacks:
        expected = a.get("expected_verdict", "malicious")
        # Match attack to triage result by overlap in affected_agents / techniques
        ai_verdict = triage_results.get("verdict", "unknown")
        ai_techniques = triage_results.get("attack_techniques", [])
        technique_match = a.get("technique", "") in ai_techniques

        if expected == "malicious":
            if ai_verdict in ("malicious", "suspicious") and technique_match:
                tp += 1
                details.append({"id": a["id"], "result": "TP"})
            else:
                fn += 1
                details.append({"id": a["id"], "result": "FN",
                                 "expected": expected, "got": ai_verdict})
        else:
            if ai_verdict == "benign":
                tn += 1
                details.append({"id": a["id"], "result": "TN"})
            else:
                fp += 1
                details.append({"id": a["id"], "result": "FP"})

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision * 100, 1),
        "recall": round(recall * 100, 1),
        "f1": round(f1 * 100, 1),
        "details": details,
    }


def fetch_and_save_triage():
    """Call the AI service triage endpoint and save results."""
    import httpx
    AI_URL = os.getenv("AI_SERVICE_URL", "http://localhost:8888")
    print("Calling AI triage endpoint…")
    try:
        r = httpx.get(f"{AI_URL}/api/triage?minutes=120", timeout=120)
        r.raise_for_status()
        result = r.json()
        TRIAGE_FILE.write_text(json.dumps(result, indent=2))
        print(f"Triage result saved to {TRIAGE_FILE}")
        return result
    except Exception as e:
        print(f"Failed to fetch triage: {e}")
        sys.exit(1)


def compute_mttr(attacks: list[dict]) -> dict:
    """Mean time from attack start to first detection alert (approx)."""
    times = []
    for a in attacks:
        start_str = a.get("start", "")
        if not start_str:
            continue
        start_dt = datetime.fromisoformat(start_str.replace("Z", "+00:00"))
        # Find earliest alert in window
        query = {
            "size": 1,
            "sort": [{"timestamp": "asc"}],
            "query": {"bool": {"must": [
                {"range": {"timestamp": {"gte": start_str}}},
                {"term": {"agent.name": a.get("target", "")}},
            ]}},
        }
        try:
            data = _os_search(query)
            hits = data["hits"]["hits"]
            if hits:
                alert_ts = hits[0]["_source"].get("timestamp", "")[:19]
                alert_dt = datetime.fromisoformat(alert_ts + "+00:00")
                delta = (alert_dt - start_dt).total_seconds()
                if delta >= 0:
                    times.append(delta)
        except Exception:
            pass
    if not times:
        return {"mttr_seconds": None, "mttr_human": "N/A"}
    avg = sum(times) / len(times)
    return {"mttr_seconds": round(avg, 1), "mttr_human": f"{avg:.0f}s ({avg/60:.1f}m)"}


def main():
    parser = argparse.ArgumentParser(description="AI SOC Lab eval harness")
    parser.add_argument("--triage", action="store_true", help="Include AI triage accuracy scoring")
    parser.add_argument("--save-triage", action="store_true", help="Fetch triage from API and save before scoring")
    args = parser.parse_args()

    print("\n" + "="*60)
    print("  AI SOC Lab — Eval Scorecard")
    print("="*60)

    attacks = load_ground_truth()
    print(f"\nGround truth: {len(attacks)} labeled attacks")

    # --- Detection coverage ---
    print("\n[1] Detection Coverage (Wazuh alerts vs attack windows)")
    det = score_detection(attacks)
    print(f"  Total attacks: {det['total_attacks']}")
    print(f"  Detected:      {det['detected']}  ✓ {', '.join(det['detected_ids'])}")
    if det["missed_ids"]:
        print(f"  Missed:        {det['missed']}  ✗ {', '.join(det['missed_ids'])}")
    print(f"  Detection Rate: {det['detection_rate']}%")

    # --- MTTR ---
    print("\n[2] Mean Time to Detect")
    mttr = compute_mttr(attacks)
    print(f"  MTTR: {mttr['mttr_human']}")

    # --- AI triage ---
    if args.save_triage or args.triage:
        if args.save_triage:
            triage_results = fetch_and_save_triage()
        elif TRIAGE_FILE.exists():
            triage_results = json.loads(TRIAGE_FILE.read_text())
        else:
            print("\n[3] AI Triage: no saved results. Run with --save-triage first.")
            triage_results = None

        if triage_results:
            print("\n[3] AI Triage Accuracy")
            triage_sc = score_triage(attacks, triage_results)
            print(f"  Precision: {triage_sc['precision']}%")
            print(f"  Recall:    {triage_sc['recall']}%")
            print(f"  F1:        {triage_sc['f1']}%")
            print(f"  TP={triage_sc['tp']} FP={triage_sc['fp']} FN={triage_sc['fn']} TN={triage_sc['tn']}")
            for d in triage_sc["details"]:
                icon = "✓" if d["result"] in ("TP", "TN") else "✗"
                print(f"    {icon} {d['id']} → {d['result']}")

    print("\n" + "="*60 + "\n")


if __name__ == "__main__":
    main()
