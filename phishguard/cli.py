"""PhishGuard command-line interface."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer

from . import __version__
from .config import ROOT

_JSON_LOG = ROOT / "logs" / "alerts.json"  # --json: one full JSON report per line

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
    show_console: bool = typer.Option(
        False, "--console", help="Afficher le rapport en couleurs dans le terminal (par défaut si ni --console ni --json)"
    ),
    to_log: bool = typer.Option(
        False, "--json", help=f"Ajouter le rapport JSON complet (une ligne par e-mail) dans {_JSON_LOG.relative_to(ROOT)}"
    ),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Écrire le JSON dans ce fichier"),
    offline: bool = typer.Option(False, "--offline", help="Aucun appel threat intelligence"),
):
    """Analyser un fichier .eml (ou un dossier) à la recherche d'indicateurs de phishing."""
    from .email_analysis import analyse_file
    from .intel import build_enricher
    from .output import console, json_out

    if not (show_console or to_log):
        show_console = True  # no output flag: colour report in the terminal

    enrich = build_enricher(offline=offline)
    if enrich is None and not offline and show_console:
        console.console.print(
            "[dim]Threat intelligence : désactivée (aucune clé API dans .env, "
            "ou module requests absent) -> pas d'appel VirusTotal / AbuseIPDB / URLhaus[/]"
        )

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

        if show_console:
            console.render_email(report)
        if to_log:
            json_out.append_log(report, _JSON_LOG)

    if to_log and reports:
        console.console.print(f"[green]{len(reports)} rapport(s) ajouté(s) à :[/] {_JSON_LOG}")

    if output and reports:
        import json as _json
        dicts = [json_out.defang_report(r.to_dict()) for r in reports]
        payload = dicts if len(dicts) > 1 else dicts[0]
        output.write_text(_json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        console.console.print(f"[green]Écrit :[/] {output}")


if __name__ == "__main__":
    app()
