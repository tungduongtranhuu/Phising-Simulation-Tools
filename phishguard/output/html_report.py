"""Jinja2 HTML report generation."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..utils import defang, defang_ip
from .labels import severity_fr, verdict_fr

_TEMPLATE_DIR = Path(__file__).parent / "templates"

_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATE_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
)
_env.filters["defang"] = defang
_env.filters["defang_ip"] = defang_ip
_env.filters["verdict_fr"] = verdict_fr
_env.filters["severity_fr"] = severity_fr


def render_email_html(report) -> str:
    tmpl = _env.get_template("report.html.j2")
    return tmpl.render(r=report, kind="email")


def write_html(report, path: str | Path, kind: str = "email") -> None:
    html = render_email_html(report)
    Path(path).write_text(html, encoding="utf-8")
