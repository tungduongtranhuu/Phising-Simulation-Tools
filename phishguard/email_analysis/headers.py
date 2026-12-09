"""Header analysis: auth results, From/Reply-To/Return-Path, Received chain."""

from __future__ import annotations

import re
from email.utils import getaddresses
import ipaddress

from ..models import Finding, Severity
from ..utils import registered_domain
from .parser import ParsedEmail

_IP_RE = re.compile(r"[\[(]?((?:\d{1,3}\.){3}\d{1,3})[\])]?")


_AUTH_SEVERITY = {
    # DMARC — checks From against SPF/DKIM; the deciding piece
    ("dmarc", "fail"):      Severity.HIGH,    # From does not match an authenticated domain → clearest sign of spoofing
    ("dmarc", "none"):      Severity.LOW,     # domain has no DMARC policy configured
    ("dmarc", "permerror"): Severity.LOW,     # malformed DMARC record

    # SPF — is the sending IP authorized?
    ("spf", "fail"):        Severity.MEDIUM,  # -all: IP not authorized
    ("spf", "softfail"):    Severity.LOW,     # ~all: flagged but still accepted
    ("spf", "permerror"):   Severity.LOW,     # broken SPF record → flag (like softfail)
    ("spf", "neutral"):     Severity.INFO,    # ?all: domain makes no assertion
    ("spf", "none"):        Severity.INFO,    # domain has no SPF record

    # DKIM — digital signature
    ("dkim", "fail"):       Severity.MEDIUM,  # bad signature: message altered or forged signature
    ("dkim", "permerror"):  Severity.MEDIUM,  # usually treated as fail
    ("dkim", "neutral"):    Severity.INFO,    # signed but could not be verified → treat like none
    ("dkim", "none"):       Severity.INFO,    # no signature → inconclusive
}

def parse_auth_results(parsed: ParsedEmail) -> dict[str, str]:
    """Extract spf/dkim/dmarc verdicts from Authentication-Results headers."""
    result = {"spf": "", "dkim": "", "dmarc": ""}
    blob = " ".join(parsed.all_headers("Authentication-Results")).lower()
    blob += " " + " ".join(parsed.all_headers("ARC-Authentication-Results")).lower()
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", blob)
        if m:
            result[mech] = m.group(1)
    return result

def parse_arc_results(parsed: ParsedEmail) -> dict[str, str]:
    """Extract spf/dkim/dmarc verdicts from ARC-Authentication-Results i= headers."""
    result = {"spf": "", "dkim": "", "dmarc": ""}
    for h in parsed.all_headers("ARC-Authentication-Results"):
        text = h.lower()
        if re.match(r"\s*i=1\s*;", text):
            for mech in result:
                m = re.search(rf"\b{mech}=(\w+)", text)
                if m:
                    result[mech] = m.group(1)
            break
    return result

def first_external_ip(parsed: ParsedEmail) -> str:
    """Walk Received headers bottom-up; return first public IP (the origin)."""
    received = parsed.all_headers("Received")
    for hop in reversed(received):
        for m in _IP_RE.finditer(hop):
            ip = m.group(1)
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_global and not addr.is_multicast:
                    return ip
            except ValueError:
                continue
    return ""

def _address(parsed: ParsedEmail, name: str) -> tuple[str, str, int, bool]:
    """(nom affiché, adresse, nb d'adresses, en-tête malformé) via le parseur RFC 5322 de Python."""
    if parsed.msg is None or parsed.msg[name] is None:
        return "", "", 0, False
    header = parsed.msg[name]
    addrs = getattr(header, "addresses", None)
    if addrs is not None:                               # From, Reply-To, To…
        valid = [a for a in addrs if a.addr_spec and "@" in a.addr_spec]
        malformed = bool(header.defects) or len(valid) != len(addrs)
        if not valid:
            return "", "", 0, True
        a = valid[0]
        return str(a.display_name), a.addr_spec.lower(), len(valid), malformed
    pairs = [(n, a) for n, a in getaddresses([str(header)]) if "@" in a]   # Return-Path
    if not pairs:
        return "", "", 0, False
    return pairs[0][0], pairs[0][1].lower(), len(pairs), False

def analyse(parsed: ParsedEmail, auth: dict[str, str]) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    meta: dict = {}

    # B1 — authentication results
    arc = parse_arc_results(parsed)
    for mech, label, fid in (("spf", "SPF", "B1"), ("dkim", "DKIM", "B1"), ("dmarc", "DMARC", "B1")):
        verdict = auth.get(mech, "")
        sev = _AUTH_SEVERITY.get((mech, verdict))
        if sev is None:
            continue
        detail = f"Authentication-Results indique {mech}={verdict}."
        # Authentication-Results fails but ARC i=1 passes → likely forwarding → downgrade to LOW (only downgrade, never upgrade)
        if arc.get(mech) == "pass" and sev in (Severity.MEDIUM, Severity.HIGH):
            sev = Severity.LOW
            detail += " ARC (i=1) indique pass : forwarding."
        findings.append(
            Finding(
                f"{fid}", f"{label} {verdict}", sev,
                detail=detail,
                recommendation="Traiter avec méfiance un e-mail non authentifié ; vérifier l'expéditeur.",
            )
        )
    # B2 — aucune authentification : spf, dkim et dmarc tous absents/none
    _NO_AUTH = ("", "none", "neutral")
    has_auth_header = bool(parsed.all_headers("Authentication-Results"))
    if has_auth_header and all(auth.get(m, "") in _NO_AUTH for m in ("spf", "dkim", "dmarc")):
        findings.append(
            Finding(
                "B2", "Aucune authentification (SPF, DKIM et DMARC absents)", Severity.HIGH,
                detail=f"spf={auth.get('spf') or '-'} dkim={auth.get('dkim') or '-'} "
                       f"dmarc={auth.get('dmarc') or '-'} — le domaine expéditeur n'est authentifié par aucun mécanisme.",
                recommendation="Un expéditeur légitime (banque, marque, administration) signe toujours ses e-mails ; traiter comme suspect.",
            )
        )
    # B3 / B6 — From vs Reply-To vs Return-Path, malformed From
    from_name, from_addr, from_count, from_malformed = _address(parsed, "from")
    _, reply_to_addr, _, _ = _address(parsed, "reply-to")
    _, return_path, _, _ = _address(parsed, "return-path")
    from_dom = registered_domain(from_addr)
    meta["from_name"] = from_name
    meta["from_addr"] = from_addr
    meta["reply_to_addr"] = reply_to_addr
    meta["return_path"] = return_path
    meta["from_domain"] = from_dom
    meta["from_malformed"] = from_malformed
    if from_malformed or from_count > 1:
        findings.append(
            Finding(
                "B6", "En-tête From malformé ou à adresses multiples", Severity.MEDIUM,
                detail=f"From brut : {parsed.header('from')!r}",
                recommendation="Un expéditeur légitime produit un From conforme ; technique fréquente pour tromper les clients de messagerie.",
            )
        )
    if reply_to_addr and registered_domain(reply_to_addr) != from_dom:
        findings.append(
            Finding(
                "B3", "Le domaine Reply-To diffère du From", Severity.MEDIUM,
                detail=f"From={from_addr} mais Reply-To={reply_to_addr}.",
                recommendation="Les réponses partiraient ailleurs — classique dans les fraudes BEC/phishing.",
            )
        )
    if return_path and registered_domain(return_path) != from_dom:
        findings.append(
            Finding(
                "B3", "Le domaine Return-Path diffère du From", Severity.LOW,
                detail=f"From={from_addr} mais Return-Path={return_path}.",
                recommendation="Peut indiquer une usurpation (NB : les ESP légitimes le font aussi).",
            )
        )

    # B5 — originating IP
    ip = first_external_ip(parsed)
    meta["sender_ip"] = ip

    return findings, meta
