"""Step-by-step inspection of urls.py on a real e-mail.

Prints what EACH function of urls.py (_cfg, _find_urls, _shown_domain,
_brand_in_subdomain, extract, analyse) produces for an .eml file, so you can check
by eye what is extracted and why a rule fires or not.

This is not an automated test (no asserts).

Usage:
    python3 tests/test_urls.py                         # default e-mail
    python3 tests/test_urls.py "samples test/x.eml"    # another e-mail
    python3 tests/test_urls.py x.eml --full            # untruncated URLs
"""

import sys
from pathlib import Path
from urllib.parse import urlparse

# Run as a script: put the repo root on sys.path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phishguard.email_analysis import urls  # noqa: E402
from phishguard.email_analysis.parser import parse_file  # noqa: E402
from phishguard.email_analysis.sender import check_lookalike  # noqa: E402
from phishguard.utils import registered_domain  # noqa: E402

DEFAULT_EMAIL = ROOT / "samples test" / "phishing" / "sample-100.eml"
FULL = "--full" in sys.argv
WIDTH = 110


# ── Display ───────────────────────────────────────────────────────────────────

def short(s: str, n: int = WIDTH) -> str:
    """Truncate long tracking URLs to keep the output readable."""
    s = " ".join(str(s).split())
    return s if FULL or len(s) <= n else s[: n - 3] + "..."


def title(t: str) -> None:
    print(f"\n{'=' * 80}\n{t}\n{'=' * 80}")


def yes(b: bool) -> str:
    return "YES" if b else "-"


# ── Steps ───────────────────────────────────────────────────────────────────

def step_email(path: Path):
    title(f"0. E-mail: {path}")
    email = parse_file(path)
    print(f"Subject    : {email.header('subject')}")
    print(f"Plain text : {len(email.text or '')} characters")
    print(f"HTML       : {len(email.html or '')} characters")
    print(f"BeautifulSoup available: {yes(urls.BeautifulSoup is not None)}")
    return email


def step_cfg():
    title("1. _cfg() — lists read from config/risky_tlds.yaml")
    cfg = urls._cfg()
    for key, values in cfg.items():
        print(f"{key:<11}: {len(values):>3} entries  {sorted(values)[:8]}{' ...' if len(values) > 8 else ''}")
    if not cfg.get("file_like"):
        print("WARNING: file_like_tlds is empty -> the file-name check (Rapport.zip) is inactive.")
    return cfg


def step_find_urls(email):
    title("2. _find_urls(plain text) — URLs written in the text/plain part")
    found = urls._find_urls(email.text)
    if not found:
        print("(none — often an HTML-only e-mail)")
    for u in found:
        print(" ", short(u))


def step_links(email, cfg):
    title("3. <a href> links — shown text, _shown_domain and comparison (B12)")
    if not email.html or urls.BeautifulSoup is None:
        print("(no HTML or no BeautifulSoup)")
        return
    soup = urls.BeautifulSoup(email.html, "html.parser")
    links = [a for a in soup.find_all("a", href=True)]
    print(f"{len(links)} <a href> tag(s)\n")
    for i, a in enumerate(links, 1):
        href = a["href"].strip()
        shown = a.get_text(strip=True)
        shown_dom = urls._shown_domain(shown, cfg["file_like"])
        real_dom = registered_domain(href) if href.lower().startswith("http") else ""
        if not href.lower().startswith("http"):
            verdict = "ignored (not http)"
        elif not shown_dom:
            verdict = "text is not a domain -> no comparison"
        elif shown_dom == real_dom:
            verdict = "same domain -> OK"
        else:
            verdict = "DIFFERENT -> B12"
        print(f"[{i}] href      : {short(href)}")
        print(f"    text      : {short(shown, 80)!r}")
        print(f"    _shown_domain = {shown_dom or '∅'}   real domain = {real_dom or '∅'}   => {verdict}")


def step_extract(email):
    title("4. extract() — final list of URLs and mismatches")
    found, mismatches = urls.extract(email.text, email.html)
    print(f"{len(found)} URL(s) (deduplicated, in order)\n")
    for i, u in enumerate(found, 1):
        print(f"[{i}] {short(u)}")
    print(f"\nmismatches ({len(mismatches)}):")
    for shown, href in mismatches:
        print(f"  text {short(shown, 50)!r} -> {short(href, 70)}")
    if not mismatches:
        print("  (none)")
    return found


def step_per_url(found, cfg):
    title("5. Per-URL checks (what analyse() looks at for each link)")
    for i, u in enumerate(found, 1):
        p = urlparse(u)
        host = p.hostname or ""
        reg = registered_domain(host)
        look = [f"{f.id} {f.title}" for f in check_lookalike(reg)] if reg else []
        brand = urls._brand_in_subdomain(host, reg)
        print(f"[{i}] {short(u, 90)}")
        print(f"    host = {host}   registered domain = {reg}")
        print(f"    B13 shortener: {yes(reg in cfg['shorteners'])}   "
              f"B11 hosting: {yes(reg in cfg['hosting'])}   "
              f"B12 '@' (username={p.username!r}): {yes(bool(p.username))}")
        print(f"    B9  check_lookalike: {look or '-'}   brand in subdomain: {brand or '-'}")


def step_analyse(email):
    title("6. analyse() — final findings (one alert per rule, except B12 link text)")
    findings, _ = urls.analyse(email.text, email.html)
    if not findings:
        print("(no URL findings)")
    for f in findings:
        print(f"{f.id:<4} {f.severity.value:<7} {f.title}")
        print(f"      {short(f.detail, 100)}")


def step_summary(found):
    title("7. Summary by domain")
    counts: dict[str, int] = {}
    for u in found:
        d = registered_domain(urlparse(u).hostname or "")
        counts[d] = counts.get(d, 0) + 1
    for d, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        print(f"{n:>3}  {d}")


# ── Main ────────────────────────────────────────────────────────────────────

def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    path = Path(args[0]) if args else DEFAULT_EMAIL
    if not path.is_file():
        print(f"File not found: {path}")
        return 1

    email = step_email(path)
    cfg = step_cfg()
    step_find_urls(email)
    step_links(email, cfg)
    found = step_extract(email)
    step_per_url(found, cfg)
    step_analyse(email)
    step_summary(found)
    return 0


if __name__ == "__main__":
    sys.exit(main())