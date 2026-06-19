# Attack range (P1)

Labeled, repeatable, MITRE ATT&CK-tagged attacks that generate telemetry for the SIEM.

```bash
python3 run.py --suite baseline   # or --suite quick
```

`run.py` orchestrates the suite and writes labels to `../../eval/ground_truth.yaml`
(technique ID, target host, timestamp window, expected verdict/severity).

## Baseline suite

| Module | Technique | Target |
|--------|-----------|--------|
| `ssh_bruteforce.py` | T1110.001 Password Guessing | victim-ssh |
| `web_exploit.py::run_sqli` | T1190 Exploit Public-Facing App | victim-web |
| `web_exploit.py::run_cmdi` | T1059.004 Unix Shell | victim-web |
| `web_exploit.py::run_traversal` | T1083 File/Directory Discovery | victim-web |
| `persistence.py` | T1053.003 Cron | victim-ssh |
| `privesc.py` | T1548.003 Sudo/SUID | victim-ssh |

`wordlists/passwords.txt` is a tiny demo list of common passwords (same throwaway
credential baked into the victim Dockerfiles) — no real secrets.
