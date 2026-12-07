"""PhishGuard command-line interface."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer

from . import __version__

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:  # pragma: no cover
    pass

app = typer.Typer(
    add_completion=False,
    help="PhishGuard — analyse statique d'e-mails de phishing (défensive).",
    no_args_is_help=True,
)


def _version_cb(value: bool):
    if value:
        typer.echo(f"PhishGuard {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", callback=_version_cb, is_eager=True, help="Afficher la version et quitter."
    ),
):
    """Outil purement défensif : PhishGuard n'envoie jamais d'e-mail, n'ouvre aucun lien et n'exécute aucun fichier."""


@app.command("email")
def email_cmd(
    target: Path = typer.Argument(..., help="Un fichier .eml, ou un dossier de fichiers .eml"),
    fmt: str = typer.Option("console", "--format", "-f", help="console | json"),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Écrire le JSON dans ce fichier"),
    html: Optional[Path] = typer.Option(None, "--html", help="Générer un rapport HTML (fichier unique)"),
    siem: bool = typer.Option(False, "--siem", help="Ajouter une ligne d'alerte compacte pour Wazuh"),
    offline: bool = typer.Option(False, "--offline", help="Aucun appel WHOIS / threat intelligence"),
    summary: bool = typer.Option(False, "--summary", help="Mode lot : afficher un tableau récapitulatif"),
):
    """Analyser un fichier .eml (ou un dossier) à la recherche d'indicateurs de phishing."""
    from .email_analysis import analyse_file
    from .intel import build_enricher
    from .output import console, html_report, json_out, siem as siem_out

    enrich = build_enricher(offline=offline)

    files: list[Path]
    if target.is_dir():
        files = sorted(target.rglob("*.eml"))
        if not files:
            console.console.print(f"[yellow]Aucun fichier .eml trouvé dans {target}[/]")
            raise typer.Exit(1)
    else:
        files = [target]

    reports = []
    for f in files:
        try:
            report = analyse_file(f, allow_network=not offline, enrich=enrich)
        except Exception as exc:  # keep batch going
            console.console.print(f"[red]Échec sur {f} : {exc}[/]")
            continue
        reports.append(report)

        if not summary and fmt == "console":
            console.render_email(report)
        elif not summary and fmt == "json":
            typer.echo(json_out.to_json(report))

        if siem:
            siem_out.emit(report)

    if summary:
        console.render_summary(reports)

    if output and reports:
        import json as _json
        payload = [r.to_dict() for r in reports] if len(reports) > 1 else reports[0].to_dict()
        output.write_text(_json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        console.console.print(f"[green]Écrit :[/] {output}")

    if html and reports:
        html_report.write_html(reports[0], html, kind="email")
        console.console.print(f"[green]Rapport HTML :[/] {html}")


if __name__ == "__main__":
    app()
