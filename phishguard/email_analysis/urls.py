"""URL extraction and analysis (B9, B11-B13). Never fetches a URL."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from ..config import risky_tlds as risky_cfg
from ..models import Finding, Severity
from ..utils import registered_domain
from .sender import _brand_map, _is_official, _words, check_lookalike

try:
    from bs4 import BeautifulSoup
    from bs4.element import NavigableString
except ImportError:  # pragma: no cover
    BeautifulSoup = None  # type: ignore[assignment]

_URL_RE = re.compile(r"\bhttps?://[^\s\"'<>)\]}]+", re.IGNORECASE)
_DOMAIN_TEXT_RE = re.compile(r"(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}", re.IGNORECASE)
_TRAILING_PUNCT = ".,;:!?"

def _cfg() -> dict:
    c = risky_cfg()
    return {
        "shorteners": set(c.get("shorteners", [])),
        "hosting": set(c.get("abusable_hosting", [])),
        "file_like": set(c.get("file_like_tlds", [])),
    }

def _find_urls(s: str) -> list[str]:
    """http(s) URLs found in free text, without sentence-ending punctuation ("…/x." -> "…/x")."""
    return [u.rstrip(_TRAILING_PUNCT) for u in _URL_RE.findall(s or "")]

def _shown_domain(text: str, file_like: set[str]) -> str:
    """Domain shown in a link's text, '' if the text contains none."""
    m = _DOMAIN_TEXT_RE.search(text or "")
    if not m:
        return ""
    dom = registered_domain(m.group(0))
    if "." not in dom:                      # skips "Facture.pdf", "Mr.Smith"…
        return ""
    # "Rapport.zip", "video.mov": a file name, unless written as an address
    if not m.group(0).lower().startswith(("http://", "https://", "www.")) \
            and dom.rsplit(".", 1)[-1] in file_like:
        return ""
    return dom

def _brand_in_subdomain(host: str, reg: str) -> str:
    """'paypal.com.verify.xyz' -> 'paypal' if a brand appears before the real domain."""
    sub = host[: -len(reg)].rstrip(".") if reg and host.endswith(reg) else ""
    if not sub:
        return ""
    words = f" {_words(sub)} "
    brand_map, _ = _brand_map()
    for brand, b in brand_map.items():
        if any(f" {n} " in words for n in b["names"]) and not (_is_official(reg, b) or reg in b["mailbox"]):
            return brand
    return ""

def extract(text: str, html: str) -> tuple[list[str], list[tuple[str, str]]]:
    """Return (all_urls, mismatches) where mismatch = (visible_text, real_href)."""
    urls: list[str] = []
    mismatches: list[tuple[str, str]] = []

    file_like = _cfg()["file_like"]
    # Plain-text URLs in the text/plain part
    urls += _find_urls(text)

    if html and BeautifulSoup is not None:
        # HTML <a href> and <form action> links, plus plain-text URLs outside <a>, <script>, <style>
        soup = BeautifulSoup(html, "html.parser")
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.lower().startswith("http"):
                urls.append(href)

                # Shown link text naming a different domain than the real href -> mismatch (B12),
                # e.g. text "www.paypal.com" but href points to evil.xyz.
                shown = a.get_text(strip=True)
                shown_dom = _shown_domain(shown, file_like)
                if shown_dom and shown_dom != registered_domain(href):
                    mismatches.append((shown, href))

        # HTML <form action> links (often used for phishing login forms)
        for form in soup.find_all("form", action=True):
            action = form["action"].strip()
            if action.lower().startswith("http"):
                urls.append(action)

        # Plain-text URLs outside <a>, <script>, <style> (often in <p> or <div>).
        for s in soup.find_all(string=True):
            if type(s) is not NavigableString or s.find_parent(["a", "script", "style"]):
                continue
            urls += _find_urls(str(s))
    elif html:
        urls += _find_urls(html)

    # de-duplicate, keep order
    seen: set[str] = set()
    deduped = [u for u in urls if not (u in seen or seen.add(u))]
    return deduped, mismatches


def analyse(text: str, html: str) -> tuple[list[Finding], list[str]]:
    cfg = _cfg()
    findings: list[Finding] = []
    urls, mismatches = extract(text, html)

    # B12 — displayed text differs from real href
    for shown, href in mismatches:
        findings.append(
            Finding(
                "B12", "Le texte du lien diffère de sa destination", Severity.HIGH,
                detail=f'Affiche "{shown}" mais pointe vers {href}.',
                recommendation="Destination masquée — signature du vol d'identifiants.",
            )
        )

    # One alert per rule per e-mail
    flagged_short = flagged_host = flagged_at = flagged_look = False

    for url in urls:
        p = urlparse(url)
        host = p.hostname or ""
        reg = registered_domain(host)

        # B13 — URL shortener (bit.ly, tinyurl.com, t.co…) hides the real destination
        if reg in cfg["shorteners"] and not flagged_short:
            findings.append(
                Finding(
                    "B13", "Un raccourcisseur d'URL masque la destination", Severity.MEDIUM, detail=url,
                    recommendation="Déplier via un service sûr avant de lui faire confiance.",
                )
            )
            flagged_short = True

        # B11 — free hosting often abused (run.app, pages.dev, github.io…)
        if reg in cfg["hosting"] and not flagged_host:
            findings.append(
                Finding(
                    "B11", f"Lien hébergé sur une plateforme gratuite ({reg})", Severity.MEDIUM, detail=url,
                    recommendation="Plateforme gratuite très utilisée pour héberger des pages de phishing.",
                )
            )
            flagged_host = True

        # B12 — "@" trick: https://paypal.com@evil.xyz actually opens evil.xyz
        if p.username and not flagged_at:
            findings.append(
                Finding(
                    "B12", "L'URL contient '@' : la vraie destination est masquée", Severity.HIGH,
                    detail=f"{url} ouvre en réalité {host}.",
                    recommendation="Tout ce qui précède '@' est ignoré par le navigateur.",
                )
            )
            flagged_at = True

        # B9 — link domain imitating a brand (lookalike or brand in a subdomain)
        if reg and not flagged_look:
            look = check_lookalike(reg)
            brand = _brand_in_subdomain(host, reg)
            if brand:
                look.append(
                    Finding(
                        "B9", f"Nom de marque '{brand}' en sous-domaine d'un domaine étranger", Severity.HIGH,
                        detail=f"{host} appartient à {reg}, pas à {brand}.",
                        recommendation="Le vrai domaine est la fin de l'adresse ; bloquer le domaine.",
                    )
                )
            for f in look:
                f.detail = f"Lien {url} — {f.detail}"
            if look:
                findings += look
                flagged_look = True

    return findings, urls
