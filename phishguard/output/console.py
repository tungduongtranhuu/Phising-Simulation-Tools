"""Rich terminal rendering for email reports."""

from __future__ import annotations

import sys

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from ..models import EmailReport, Severity
from ..utils import defang, defang_ip
from .labels import severity_fr, verdict_fr

# On Windows the default console codepage (cp1252) cannot encode characters that
# routinely appear in email (accents, arrows, defanged markers). Force UTF-8.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except Exception:
        pass

console = Console()

_SEV_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
_VERDICT_STYLE = {"phishing": "bold white on red", "suspicious": "bold yellow", "clean": "bold green"}


def _findings_table(report) -> Table:
    t = Table(show_lines=False, expand=True)
    t.add_column("ID", width=5)
    t.add_column("Sévérité", width=9)
    t.add_column("Constat")
    t.add_column("Pts", justify="right", width=5)
    for f in sorted(report.findings, key=lambda x: x.points, reverse=True):
        style = _SEV_STYLE.get(f.severity, "")
        t.add_row(f.id, f"[{style}]{severity_fr(f.severity)}[/]", f.title, str(f.points))
    return t


def render_email(report: EmailReport) -> None:
    vstyle = _VERDICT_STYLE.get(report.verdict, "")
    auth = report.auth
    console.print(
        Panel(
            f"[bold]{report.subject or '(sans objet)'}[/]\n"
            f"Expéditeur : {report.sender}   IP : {defang_ip(report.sender_ip) or 'n/d'}\n"
            f"Auth : spf={auth.get('spf') or '?'} dkim={auth.get('dkim') or '?'} "
            f"dmarc={auth.get('dmarc') or '?'}\n"
            f"Score : [bold]{report.score}[/]   "
            f"Verdict : [{vstyle}] {verdict_fr(report.verdict).upper()} [/]   "
            f"MITRE : {', '.join(report.mitre) or '-'}",
            title=f"PhishGuard · Analyse d'e-mail · {report.file}", border_style="blue",
        )
    )
    if report.findings:
        console.print(_findings_table(report))

    iocs = report.iocs
    if iocs.urls or iocs.ips or iocs.hashes:
        ioc_t = Table(title="IOC (neutralisés)", expand=True)
        ioc_t.add_column("Type", width=8)
        ioc_t.add_column("Valeur")
        for u in iocs.urls:
            ioc_t.add_row("url", defang(u))
        for ip in iocs.ips:
            ioc_t.add_row("ip", defang_ip(ip))
        for h in iocs.hashes:
            ioc_t.add_row("sha256", h)
        console.print(ioc_t)

    render_intel(report)


_INTEL_TITLES = {"vt": "VirusTotal (hash)", "abuseipdb": "AbuseIPDB (IP)", "urlhaus": "URLhaus (URL)"}
_KEY_NAMES = {"vt": "VT_API_KEY", "abuseipdb": "ABUSEIPDB_API_KEY", "urlhaus": "URLHAUS_KEY"}
_NO_IOC = {"vt": "aucune pièce jointe", "abuseipdb": "aucune IP expéditrice", "urlhaus": "aucune URL"}
_HTTP_LABEL = {
    200: "[green]OK (clé acceptée)[/]",
    401: "[bold red]CLÉ REFUSÉE[/]",
    403: "[bold red]CLÉ REFUSÉE[/]",
    404: "[green]OK (clé acceptée)[/] — inconnu de la base",
    429: "[bold red]QUOTA DÉPASSÉ[/]",
}


def _call_status(res: dict) -> str:
    """How the answer was obtained: cache, HTTP code, or network error."""
    if res.get("cached"):
        return "[cyan]cache (< 24 h, pas d'appel)[/]"
    if "http" in res:
        code = res["http"]
        return f"HTTP {code} {_HTTP_LABEL.get(code, '[yellow]réponse inattendue[/]')}"
    return f"[bold red]erreur réseau[/] ({res.get('exc', '?')})"


def _call_result(service: str, res: dict) -> str:
    """What the service said about the IOC (empty when the call failed)."""
    if res.get("error"):
        return "[yellow]pas de verdict[/]"
    if service == "vt":
        if not res.get("found"):
            return "hash inconnu de VirusTotal"
        style = "bold red" if res.get("malicious", 0) >= 3 else "green"
        return f"[{style}]malicious={res.get('malicious', 0)}[/] suspicious={res.get('suspicious', 0)}"
    if service == "abuseipdb":
        style = "bold red" if res.get("score", 0) > 50 else "green"
        line = f"[{style}]score={res.get('score', 0)}[/] pays={escape(res.get('country') or '?')} isp={escape(res.get('isp') or '?')}"
        if res.get("quota"):
            line += f"\n   quota restant : {res['quota']}"
        return line
    if res.get("listed"):
        return f"[bold red]LISTÉE[/] ({escape(res.get('threat') or 'malveillante')}, {escape(res.get('status') or '?')})"
    return "[green]non listée[/]"


def _show_ioc(service: str, ioc: str) -> str:
    if service == "vt":
        return f"{ioc[:16]}…"
    if service == "abuseipdb":
        return escape(defang_ip(ioc))
    return escape(defang(ioc))


def render_intel(report: EmailReport) -> None:
    """Show every threat-intel call made for this e-mail, clean results included."""
    if not report.intel:
        return
    console.print("[bold]Threat intelligence[/]")
    for service, title in _INTEL_TITLES.items():
        console.print(f"\n=== {title} ===")
        for e in (e for e in report.intel if e["service"] == service):
            skip = e.get("skip")
            if skip == "no_key":
                console.print(f"[dim]pas de clé {_KEY_NAMES[service]} -> pas d'appel[/]")
            elif skip == "no_ioc":
                console.print(f"[dim]{_NO_IOC[service]} -> pas d'appel[/]")
            elif skip == "limit":
                console.print(f"[dim]{e['count']} URL non vérifiées (limite : 10 par e-mail)[/]")
            else:
                res = e.get("res") or {}
                console.print(
                    f"{_show_ioc(service, e['ioc'])}  {_call_status(res)}  {_call_result(service, res)}",
                    soft_wrap=True,
                )
    console.print()


def render_summary(reports: list[EmailReport]) -> None:
    t = Table(title="Récapitulatif du lot", expand=True)
    t.add_column("Fichier")
    t.add_column("Verdict")
    t.add_column("Score", justify="right")
    t.add_column("Expéditeur")
    for r in reports:
        vstyle = _VERDICT_STYLE.get(r.verdict, "")
        t.add_row(r.file, f"[{vstyle}]{verdict_fr(r.verdict)}[/]", str(r.score), r.sender_domain)
    console.print(t)
    counts: dict[str, int] = {}
    for r in reports:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    console.print("  ".join(f"{verdict_fr(k)}={v}" for k, v in sorted(counts.items())))
