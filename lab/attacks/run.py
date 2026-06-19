#!/usr/bin/env python3
"""AI SOC Lab — P1 attack suite runner.

Fire labeled, MITRE-tagged attacks against victim containers and write
ground truth to eval/ground_truth.yaml for P2+ AI triage evaluation.

Usage:
    python3 lab/attacks/run.py --suite baseline
"""
import argparse
import datetime
import sys
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).parent.parent.parent
sys.path.insert(0, str(Path(__file__).parent))

GROUND_TRUTH = ROOT / "eval" / "ground_truth.yaml"

SUITES = {
    "baseline": [
        # (id, module.fn, technique, target, severity)
        ("ssh-bruteforce-001",  "modules.ssh_bruteforce:run",   "T1110.001", "victim-ssh", "high"),
        ("web-sqli-001",        "modules.web_exploit:run_sqli", "T1190",     "victim-web", "high"),
        ("web-cmdi-001",        "modules.web_exploit:run_cmdi", "T1059.004", "victim-web", "critical"),
        ("web-traversal-001",   "modules.web_exploit:run_traversal", "T1083","victim-web", "medium"),
        ("persistence-cron-001","modules.persistence:run",      "T1053.003", "victim-ssh", "high"),
        ("privesc-enum-001",    "modules.privesc:run",          "T1548.003", "victim-ssh", "medium"),
    ],
    "quick": [
        ("ssh-bruteforce-001",  "modules.ssh_bruteforce:run",   "T1110.001", "victim-ssh", "high"),
        ("web-cmdi-001",        "modules.web_exploit:run_cmdi", "T1059.004", "victim-web", "critical"),
    ],
}


def _load_fn(spec: str):
    """Load a callable from 'module.path:function_name' spec."""
    mod_path, fn_name = spec.split(":")
    import importlib
    mod = importlib.import_module(mod_path)
    return getattr(mod, fn_name)


def run_suite(suite_name: str, dry_run: bool = False):
    attacks = SUITES.get(suite_name)
    if not attacks:
        print(f"Unknown suite '{suite_name}'. Available: {list(SUITES)}")
        sys.exit(1)

    print(f"\n[AI SOC Lab] Attack suite: {suite_name!r}  ({len(attacks)} attacks)")
    print("=" * 60)

    results = []
    for attack_id, fn_spec, technique, target, severity in attacks:
        print(f"\n[*] {attack_id}  technique={technique}  target={target}")
        if dry_run:
            print("    (dry-run, skipping)")
            continue

        fn = _load_fn(fn_spec)
        start = datetime.datetime.utcnow()
        try:
            fn()
            status = "executed"
        except Exception as e:
            print(f"    WARN: {e}")
            status = "partial"
        end = datetime.datetime.utcnow()

        results.append({
            "id": attack_id,
            "technique": technique,
            "target": target,
            "start": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "end": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "status": status,
            "expected_verdict": "malicious",
            "expected_severity": severity,
        })
        time.sleep(3)  # gap so Wazuh timestamps are distinct per attack

    if results:
        data = {"attacks": results}
        GROUND_TRUTH.write_text(
            yaml.dump(data, default_flow_style=False, sort_keys=False)
        )
        print(f"\n[+] Ground truth written → {GROUND_TRUTH}")
        print(f"    {len(results)} attacks labeled.")

    print("\n[done]")


def main():
    parser = argparse.ArgumentParser(description="AI SOC Lab attack runner")
    parser.add_argument("--suite", default="baseline", choices=list(SUITES),
                        help="Attack suite to run")
    parser.add_argument("--dry-run", action="store_true",
                        help="Print attacks without executing")
    args = parser.parse_args()
    run_suite(args.suite, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
