"""
virustotal.py - Optional VirusTotal API integration
"""

import requests
import time


def check_hash(sha256: str, api_key: str) -> dict:
    """Query VirusTotal v3 API with a file hash."""
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    headers = {"x-apikey": api_key}
    try:
        r = requests.get(url, headers=headers, timeout=15)
        if r.status_code == 200:
            data = r.json().get("data", {})
            attrs = data.get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "found": True,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "total": sum(stats.values()),
                "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
            }
        elif r.status_code == 404:
            return {"found": False, "error": "Hash not found in VirusTotal database."}
        elif r.status_code == 401:
            return {"found": False, "error": "Invalid VirusTotal API key."}
        else:
            return {"found": False, "error": f"API returned status {r.status_code}."}
    except requests.RequestException as e:
        return {"found": False, "error": str(e)}


def upload_and_scan(apk_path: str, api_key: str) -> dict:
    """Upload file to VirusTotal for scanning (use for new/unknown files)."""
    url = "https://www.virustotal.com/api/v3/files"
    headers = {"x-apikey": api_key}
    try:
        with open(apk_path, "rb") as f:
            r = requests.post(url, headers=headers, files={"file": f}, timeout=60)
        if r.status_code == 200:
            analysis_id = r.json().get("data", {}).get("id", "")
            # Poll for results
            for _ in range(10):
                time.sleep(15)
                ar = requests.get(
                    f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                    headers=headers, timeout=15
                )
                if ar.status_code == 200:
                    status = ar.json().get("data", {}).get("attributes", {}).get("status")
                    if status == "completed":
                        stats = ar.json()["data"]["attributes"].get("stats", {})
                        return {
                            "found": True,
                            "malicious": stats.get("malicious", 0),
                            "suspicious": stats.get("suspicious", 0),
                            "harmless": stats.get("harmless", 0),
                            "undetected": stats.get("undetected", 0),
                            "total": sum(stats.values()),
                        }
            return {"found": False, "error": "Analysis timed out."}
        else:
            return {"found": False, "error": f"Upload failed with status {r.status_code}."}
    except Exception as e:
        return {"found": False, "error": str(e)}
