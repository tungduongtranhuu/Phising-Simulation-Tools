"""French display labels for verdicts and severities.

Internal values (``phishing``, ``suspicious``, ``clean``, ``high``…) stay in
English because they are part of the JSON output; only what humans
read is translated.
"""

from __future__ import annotations

VERDICT_FR = {"phishing": "phishing", "suspicious": "suspect", "clean": "sain"}
SEVERITY_FR = {
    "critical": "critique",
    "high": "élevée",
    "medium": "moyenne",
    "low": "faible",
    "info": "info",
}


def verdict_fr(value: str) -> str:
    return VERDICT_FR.get(value, value)


def severity_fr(value) -> str:
    key = getattr(value, "value", value)
    return SEVERITY_FR.get(key, key)
