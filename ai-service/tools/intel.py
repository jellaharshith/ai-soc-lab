"""Intel tool — IOC enrichment. Live APIs optional; offline heuristics by default."""
import ipaddress, os
import httpx

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
VIRUSTOTAL_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")


def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def enrich_ip(ip: str) -> dict:
    """Look up an IP. Uses live APIs if keys configured, offline otherwise."""
    result: dict = {
        "ip": ip,
        "is_private": _is_private(ip),
        "abuseipdb": None,
        "virustotal": None,
        "verdict": "unknown",
        "confidence": 0,
    }

    if result["is_private"]:
        result["verdict"] = "internal"
        return result

    if ABUSEIPDB_KEY:
        try:
            r = httpx.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 30},
                headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                timeout=6,
            )
            if r.status_code == 200:
                d = r.json().get("data", {})
                result["abuseipdb"] = {
                    "score": d.get("abuseConfidenceScore", 0),
                    "reports": d.get("totalReports", 0),
                    "country": d.get("countryCode", ""),
                    "isp": d.get("isp", ""),
                }
        except Exception:
            pass

    if VIRUSTOTAL_KEY:
        try:
            r = httpx.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": VIRUSTOTAL_KEY},
                timeout=6,
            )
            if r.status_code == 200:
                stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                result["virustotal"] = {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                }
        except Exception:
            pass

    # Verdict logic
    abuse_score = (result["abuseipdb"] or {}).get("score", 0)
    vt_mal = (result["virustotal"] or {}).get("malicious", 0)

    if abuse_score > 50 or vt_mal > 5:
        result["verdict"] = "malicious"
        result["confidence"] = max(abuse_score, min(vt_mal * 15, 99))
    elif abuse_score > 20 or vt_mal > 0:
        result["verdict"] = "suspicious"
        result["confidence"] = max(abuse_score, vt_mal * 10)
    else:
        result["verdict"] = "unknown"
        result["confidence"] = 0

    return result
