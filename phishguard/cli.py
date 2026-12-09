"""PhishGuard command-line interface."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer

from .config import ROOT

_JSON_LOG = ROOT / "logs" / "alerts.json"  # --json: one full JSON report per line

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:  # pragma: no cover
    pass

class _HelpGroup(typer.core.TyperGroup):
    """Top-level help that also shows the `email` arguments in their own panel."""

    def collect_usage_pieces(self, ctx) -> list[str]:
        # "COMMAND [ARGS]..." -> "email TARGET [ARGS]..."
        return [
            "email TARGET [ARGS]..." if p == "COMMAND [ARGS]..." else p
            for p in super().collect_usage_pieces(ctx)
        ]

    def format_help(self, ctx, formatter) -> None:
        try:
            from rich.console import Console
            from rich.padding import Padding
            from rich.panel import Panel
            from rich.table import Table
            from rich.text import Text
        except ImportError:  # no rich: plain Click help
            return super().format_help(ctx, formatter)

        epilog, self.epilog = self.epilog, None  # printed after our panel
        try:
            super().format_help(ctx, formatter)
        finally:
            self.epilog = epilog

        cmd = self.commands.get("email")
        if cmd is not None:
            # TARGET (positional) gets its own panel, the email options another one
            target = Table(box=None, show_header=False, pad_edge=False, padding=(0, 1))
            options = Table(box=None, show_header=False, pad_edge=False, padding=(0, 1))
            for p in cmd.params:
                if p.name == "help":
                    continue
                if p.param_type_name == "argument":
                    table, name, kind = target, p.name.upper(), "<path>"
                else:
                    table, name = options, ", ".join(p.opts)
                    kind = "" if p.is_flag else f"<{p.metavar or 'FICHIER'}>"
                table.add_row(Text(name, "bold cyan"), Text(kind, "bold yellow"), Text(p.help or ""))
            for title, table in (("Target", target), ("Arguments", options)):
                if table.row_count:
                    Console().print(Panel(
                        table, title=title, title_align="left", border_style="dim",
                    ))

        if epilog:
            lines = [Text(" " + line.strip() if line.startswith(" ") else line)
                     for line in epilog.split("\n\n")]
            Console().print(Padding(Text("\n").join(lines), 1))


app = typer.Typer(
    cls=_HelpGroup,
    add_completion=False,
    help="",
    no_args_is_help=True,
    epilog=(
        "Exemples :\n\n"
        "  python -m phishguard email dossier/ --offline\n\n"
        "  python -m phishguard email mail.eml --json -o rapport.json\n\n"
    ),
)


@app.callback()  # kept so that `email` stays an explicit sub-command
def main():
    """Outil purement défensif : PhishGuard n'envoie jamais d'e-mail, n'ouvre aucun lien et n'exécute aucun fichier."""


@app.command(
    "email",
    hidden=True,  # no "Commands" panel: usage line and Target/Arguments panels describe it
    short_help=(
        "Analyser un .eml ou un dossier.  "
    ),
)
def email_cmd(
    target: Path = typer.Argument(..., help="Un fichier .eml, ou un dossier de fichiers .eml"),
    show_console: bool = typer.Option(
        False, "--console", help="Afficher le rapport en couleurs dans le terminal"
    ),
    to_log: bool = typer.Option(
        False, "--json", help=f"Ajouter par défaut le rapport JSON complet dans {_JSON_LOG.relative_to(ROOT)}"
    ),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Écrire le JSON dans ce fichier"),
    offline: bool = typer.Option(False, "--offline", help="Aucun appel d'API de threat intelligence"),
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
