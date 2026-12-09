"""Attachment analysis (B19-B21). Files are hashed/typed in memory, never run."""

from __future__ import annotations

import hashlib
import re

from ..config import risky_tlds as risky_cfg
from ..models import Finding, Severity
from .parser import Attachment

try:
    import magic  # python-magic
except Exception:  # pragma: no cover
    magic = None

_DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|zip)\.(exe|scr|js|vbs|bat|cmd|com|pif|lnk|hta)$",
    re.IGNORECASE,
)


def _dangerous_exts() -> set[str]:
    return set(risky_cfg().get("dangerous_extensions", []))


def analyse(attachments: list[Attachment]) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    hashes: list[str] = []
    dangerous = _dangerous_exts()

    for att in attachments:
        name = att.filename
        payload = att.payload
        sha256 = hashlib.sha256(payload).hexdigest() if payload else ""
        if sha256:
            hashes.append(sha256)

        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""

        # B20 — dangerous extension
        if ext in dangerous:
            findings.append(
                Finding(
                    "B20", f"Extension de pièce jointe dangereuse : {name}", Severity.HIGH,
                    detail=f"sha256={sha256}",
                    recommendation="Ne pas ouvrir ; si nécessaire, faire détoner dans une sandbox isolée.",
                )
            )

        # B21 — double extension
        if _DOUBLE_EXT_RE.search(name):
            findings.append(
                Finding(
                    "B21", f"Double extension masquant un exécutable : {name}", Severity.HIGH,
                    detail=f"sha256={sha256}",
                    recommendation="Fort indicateur de malware ; mettre en quarantaine.",
                )
            )

        # B19 — real type vs claimed extension
        if magic is not None and payload:
            try:
                mime = magic.from_buffer(payload, mime=True)
            except Exception:
                mime = ""
            if mime:
                exe_like = mime in (
                    "application/x-dosexec", "application/x-msdownload",
                    "application/x-executable", "application/x-mach-binary",
                )
                if exe_like and ext not in ("exe", "dll", "scr", "com"):
                    findings.append(
                        Finding(
                            "B19", f"Type de fichier incohérent : {name} est en réalité {mime}", Severity.HIGH,
                            detail=f"Annoncé .{ext} mais magic détecte {mime}. sha256={sha256}",
                            recommendation="Usurpation d'extension ; traiter comme malveillant.",
                        )
                    )

    return findings, hashes
