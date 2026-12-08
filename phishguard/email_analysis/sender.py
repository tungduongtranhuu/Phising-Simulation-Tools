"""Sender domain analysis: display-name spoof, lookalike, punycode (B4, B9-B10)."""

from __future__ import annotations

import re
import unicodedata

from ..config import brands as brands_cfg
from ..models import Finding, Severity
from ..utils import levenshtein, registered_domain


def _words(text: str) -> str:
    """'Crédit-Agricole Sécurité' -> 'credit agricole securite' (sans accents, minuscules)."""
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c)).lower()
    return " ".join(re.findall(r"[a-z0-9]+", text))


def _brand_map() -> tuple[dict[str, dict], int]:
    """brands.yaml -> {marque: {names, domains, mailbox, any_tld}}."""
    cfg = brands_cfg()
    out: dict[str, dict] = {}
    for brand, val in (cfg.get("brands") or {}).items():
        names = val.get("names") or ([] if val.get("generic") else [brand.replace("-", " ")])
        out[brand] = {
            "names": [_words(n) for n in names],
            "domains": set(val.get("domains") or []),
            "mailbox": set(val.get("mailbox_domains") or []),
            "any_tld": bool(val.get("any_tld")),
        }
    return out, int(cfg.get("max_distance", 2))


def _is_official(domain: str, b: dict) -> bool:
    """Domaine d'envoi officiel. Les mailbox_domains (gmail.com…) ne comptent PAS."""
    if domain in b["domains"]:
        return True
    return b["any_tld"] and domain.split(".")[0] in {d.split(".")[0] for d in b["domains"]}


_EMAIL_IN_NAME = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")


def check_display_name(from_name: str, from_domain: str) -> list[Finding]:
    """B4 — le nom affiché ne correspond pas au domaine réel de l'expéditeur."""
    if not from_name or not from_domain:
        return []
    findings: list[Finding] = []

    # Adresse e-mail dans le nom affiché : "service@paypal.com" <x@evil.xyz>
    m = _EMAIL_IN_NAME.search(unicodedata.normalize("NFKC", from_name))
    if m and registered_domain(m.group(1)) != from_domain:
        findings.append(
            Finding(
                "B4", "Le nom affiché contient une autre adresse e-mail", Severity.HIGH,
                detail=f'"{from_name}" mais l\'expéditeur réel est @{from_domain}.',
                recommendation="Technique pour tromper les clients mobiles qui n'affichent que le nom.",
            )
        )

    # Nom de marque (mot entier) dans le nom affiché, domaine non officiel
    name = f" {_words(from_name)} "
    brand_map, _ = _brand_map()
    for brand, b in brand_map.items():
        if any(f" {n} " in name for n in b["names"]) and not _is_official(from_domain, b):
            findings.append(
                Finding(
                    "B4", f"Le nom affiché usurpe '{brand}'", Severity.HIGH,
                    detail=f'"{from_name}" <...@{from_domain}> — ce domaine n\'appartient pas à {brand}.',
                    recommendation="Usurpation de marque classique ; vérifier par un canal connu.",
                )
            )
            break
    return findings


# Homoglyphes courants : chiffres/lettres qui se ressemblent
_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})


def _deconfuse(core: str) -> str:
    """'g00gle' -> 'google', 'rnicrosoft' -> 'microsoft', 'paypa1' -> 'paypal'."""
    return core.translate(_HOMOGLYPHS).replace("rn", "m").replace("vv", "w")


def check_lookalike(domain: str) -> list[Finding]:
    """B9/B10 — domaine qui imite une marque (homoglyphes, combosquatting, faute de frappe)."""
    findings: list[Finding] = []
    if not domain:
        return findings

    # B10 — punycode
    if "xn--" in domain:
        findings.append(
            Finding(
                "B10", "Domaine punycode (IDN)", Severity.HIGH, detail=domain,
                recommendation="Risque d'attaque par homoglyphes ; décoder et comparer à la vraie marque.",
            )
        )

    brand_map, max_dist = _brand_map()
    all_legit = [b["domains"] | b["mailbox"] for b in brand_map.values()]
    # domaine officiel d'une marque QUELCONQUE -> jamais un sosie
    if any(domain in legit for legit in all_legit):
        return findings

    core = domain.split(".")[0]
    clean = _deconfuse(core)
    tokens = set(re.split(r"[-_0-9]+", core)) - {""}

    for legit_domains in all_legit:
        for legit in legit_domains:
            brand = legit.split(".")[0]
            if len(brand) < 4:
                continue  # ups, caf, mac… : trop courts, trop de faux positifs
            if clean == brand:
                reason = "caractères ressemblants (homoglyphes)"
            elif brand in tokens or core.startswith(brand) or (len(brand) >= 6 and brand in core):
                reason = "nom de marque combiné à d'autres mots"
            elif len(brand) >= 5 and 0 < levenshtein(clean, brand) <= max_dist:
                reason = "faute de frappe"
            else:
                continue
            findings.append(
                Finding(
                    "B9", f"Sosie de {legit} ({reason})", Severity.HIGH,
                    detail=f"{domain} imite {legit}.",
                    recommendation="Domaine imitant une marque ; bloquer le domaine.",
                )
            )
            return findings
    return findings

def analyse(from_name: str, from_domain: str) -> list[Finding]:
    return check_display_name(from_name, from_domain) + check_lookalike(from_domain)
