"""Test the 3 API keys (VirusTotal, AbuseIPDB, URLhaus) directly on an .eml file.

For each IOC of the e-mail (attachment hashes, sending IP, URLs), the script calls
the API and prints the HTTP status, so you can see whether the key is accepted.
No cache: every call really goes to the server.

Usage :
    python3 tests/test_intel.py "samples test/phishing/sample-1000.eml"
"""

import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv  # noqa: E402
import requests  # noqa: E402

from phishguard.email_analysis import attachments, headers, urls  # noqa: E402
from phishguard.email_analysis.parser import parse_file  # noqa: E402

load_dotenv(ROOT / ".env")
VT_KEY = os.getenv("VT_API_KEY", "").strip()
ABUSE_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
URLHAUS_KEY = os.getenv("URLHAUS_KEY", "").strip()

STATUS = {
    200: "OK (clé acceptée)",
    401: "CLÉ REFUSÉE",
    404: "OK (clé acceptée) — inconnu de la base",
    429: "QUOTA DÉPASSÉ",
}


def status(r: requests.Response) -> str:
    return f"HTTP {r.status_code} {STATUS.get(r.status_code, '— ' + r.text[:150])}"


def title(t: str) -> None:
    print(f"\n=== {t} ===")


def main() -> int:
    if len(sys.argv) < 2 or not Path(sys.argv[1]).is_file():
        print(__doc__)
        return 1

    # IOCs of the e-mail
    email = parse_file(sys.argv[1])
    _, hashes = attachments.analyse(email.attachments)
    _, meta = headers.analyse(email, headers.parse_auth_results(email))
    found, _ = urls.extract(email.text, email.html)
    hashes = list(dict.fromkeys(hashes))
    ip = meta.get("sender_ip", "")
    print(f"{Path(sys.argv[1]).name} : {len(hashes)} hash, IP={ip or '∅'}, {len(found)} URL")

    # VirusTotal — attachment hashes
    title("VirusTotal (hash)")
    if not VT_KEY:
        print("pas de clé VT_API_KEY")
    elif not hashes:
        print("aucune pièce jointe -> pas d'appel")
    for i, h in enumerate(hashes[:4]):                 # free tier limit: 4 requests/minute
        if i:
            time.sleep(15)
        r = requests.get(f"https://www.virustotal.com/api/v3/files/{h}",
                         headers={"x-apikey": VT_KEY}, timeout=15)
        print(f"{h[:16]}…  {status(r)}")
        if r.ok:
            s = r.json()["data"]["attributes"]["last_analysis_stats"]
            print(f"   malicious={s.get('malicious')} suspicious={s.get('suspicious')}")

    # AbuseIPDB — sending IP
    title("AbuseIPDB (IP)")
    if not ABUSE_KEY:
        print("pas de clé ABUSEIPDB_API_KEY")
    elif not ip:
        print("aucune IP expéditrice -> pas d'appel")
    else:
        r = requests.get("https://api.abuseipdb.com/api/v2/check",
                         headers={"Key": ABUSE_KEY, "Accept": "application/json"},
                         params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=15)
        print(f"{ip}  {status(r)}")
        if r.ok:
            d = r.json()["data"]
            print(f"   score={d.get('abuseConfidenceScore')} pays={d.get('countryCode')} isp={d.get('isp')}")
            print(f"   quota restant : {r.headers.get('X-RateLimit-Remaining')}/{r.headers.get('X-RateLimit-Limit')}")

    # URLhaus — URLs of the e-mail
    title("URLhaus (URL)")
    if not found:
        print("aucune URL -> pas d'appel")
    for u in found[:10]:
        r = requests.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": u},
                          headers={"Auth-Key": URLHAUS_KEY} if URLHAUS_KEY else {}, timeout=15)
        listed = r.ok and r.json().get("query_status") == "ok"
        print(f"{status(r)}  {'LISTÉE' if listed else 'non listée'}  {u[:80]}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except requests.RequestException as e:
        print(f"\nErreur réseau (pas de connexion, proxy, DNS…) : {e}")
        sys.exit(1)