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

# Harmless-looking first extension of a double extension (B21).
_DECOY_EXTS = r"pdf|docx?|xlsx?|jpe?g|png|txt|zip"


def _dangerous_exts() -> set[str]:
    return {str(e).lower() for e in risky_cfg().get("dangerous_extensions", [])}


def _double_ext_re(dangerous: set[str]) -> re.Pattern[str] | None:
    """'Facture.pdf.exe'-style names, built from the same YAML list as B20."""
    if not dangerous:
        return None
    alts = "|".join(re.escape(e) for e in sorted(dangerous))
    return re.compile(rf"\.({_DECOY_EXTS})\.({alts})$", re.IGNORECASE)


def analyse(attachments: list[Attachment]) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    hashes: list[str] = []
    dangerous = _dangerous_exts()
    double_ext = _double_ext_re(dangerous)

    for att in attachments:
        name = att.filename
        payload = att.payload
        sha256 = hashlib.sha256(payload).hexdigest() if payload else ""
        if sha256:
            hashes.append(sha256)

        # Determine the extension (B20/B21) and check for double extensions (B21).
        #e.g. "facture.pdf.exe" -> ext="exe", double_ext matches ".pdf.exe"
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
        if double_ext and double_ext.search(name):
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
                    "application/x-dosexec", # Windows PE (.exe, .dll)
                    "application/x-msdownload", # Windows PE
                    "application/x-executable", # Linux ELF
                    "application/x-mach-binary", # macOS Mach-O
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
