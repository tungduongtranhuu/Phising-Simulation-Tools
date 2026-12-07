"""Parse a .eml file into a structured, analysis-friendly object.

Static only: attachments are read into memory for hashing/typing but never
written to disk or executed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    payload: bytes = field(repr=False, default=b"")


@dataclass
class ParsedEmail:
    path: str
    raw: bytes = field(repr=False, default=b"")
    msg: EmailMessage | None = field(repr=False, default=None)
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    html: str = ""
    attachments: list[Attachment] = field(default_factory=list)

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def all_headers(self, name: str) -> list[str]:
        if self.msg is None:
            return []
        return [str(v) for v in self.msg.get_all(name, [])]


def parse_file(path: str | Path) -> ParsedEmail:
    path = Path(path)
    raw = path.read_bytes()
    msg = BytesParser(policy=policy.default).parsebytes(raw)

    parsed = ParsedEmail(path=str(path), raw=raw, msg=msg)
    for k, v in msg.items():
        parsed.headers.setdefault(k.lower(), str(v))

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()

        is_body = ctype in ("text/plain", "text/html") and disp != "attachment" and not filename
        if not is_body:
            payload = part.get_payload(decode=True) or b""
            parsed.attachments.append(
                Attachment(
                    filename=filename or "unnamed",
                    content_type=ctype,
                    size=len(payload),
                    payload=payload,
                )
            )
        elif ctype == "text/plain" and not parsed.text:
            parsed.text = _safe_body(part)
        elif ctype == "text/html" and not parsed.html:
            parsed.html = _safe_body(part)

    return parsed


def _safe_body(part) -> str:
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
    except Exception:
        pass
    payload = part.get_payload(decode=True) or b""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, "replace")
    except LookupError:
        return payload.decode("utf-8", "replace")


if __name__ == "__main__":
    import sys

    p = parse_file(sys.argv[1])
    print("path:", p.path)
    print("raw:", len(p.raw), "bytes")
    #print("headers:", [key for key,value in p.headers.items()])
    print("dkim:", p.header("dkim-signature"))
    print("text:", len(p.text), "characters")
    print("html:", len(p.html), "words")
    for att in p.attachments:
        print("Attachment:", att.filename, att.content_type, att.size, "bytes")