"""Check attachments.py (B19, B20, B21 + SHA256) on real .eml files.

For each attachment, the expected rules are recomputed here step by step and
compared with what attachments.analyse() returns. Prints OK/FAIL per attachment
and exits with 1 if anything differs.

    python3 tests/test_attachments.py "samples test/phishing/invoice_double_ext.eml"
    python3 tests/test_attachments.py a.eml b.eml ...
"""

import hashlib
import sys
from pathlib import Path

# Run as a script: put the repo root on sys.path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phishguard.email_analysis import attachments as att_mod  # noqa: E402
from phishguard.email_analysis.parser import parse_file  # noqa: E402

MAGIC = att_mod.magic  # None when python-magic is missing -> B19 not checked
EXE_MIMES = {
    "application/x-dosexec", "application/x-msdownload",
    "application/x-executable", "application/x-mach-binary",
}


def expected(att, dangerous, double_ext) -> tuple[set[str], str]:
    """Rules this attachment should trigger, and its real MIME type."""
    name, payload = att.filename, att.payload
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    rules = set()
    if ext in dangerous:
        rules.add("B20")
    if double_ext and double_ext.search(name):
        rules.add("B21")
    mime = MAGIC.from_buffer(payload, mime=True) if MAGIC and payload else "-"
    if mime in EXE_MIMES and ext not in ("exe", "dll", "scr", "com"):
        rules.add("B19")
    return rules, mime


def check(path: Path) -> int:
    """Print one line per attachment; return the number of failures."""
    email = parse_file(path)
    print(f"\n== {path}  ({len(email.attachments)} attachment(s))")

    dangerous = att_mod._dangerous_exts()
    double_ext = att_mod._double_ext_re(dangerous)
    if not dangerous:
        print("   WARNING: no dangerous extensions loaded (PyYAML missing?) -> B20/B21 inactive")

    failures = 0
    for att in email.attachments:
        want, mime = expected(att, dangerous, double_ext)
        findings, hashes = att_mod.analyse([att])          # one file at a time
        got = {f.id for f in findings}
        sha = hashlib.sha256(att.payload).hexdigest() if att.payload else ""
        ok = got == want and hashes == ([sha] if sha else [])
        failures += not ok
        print(f"   {'OK  ' if ok else 'FAIL'} {att.filename}")
        print(f"        mime={mime}  expected={sorted(want) or '-'}  got={sorted(got) or '-'}")
        print(f"        sha256={sha or '-'}")
    return failures


def main() -> int:
    paths = [Path(a) for a in sys.argv[1:]]
    if not paths:
        print(__doc__)
        return 1
    if MAGIC is None:
        print("python-magic missing: B19 is not checked")

    failures = 0
    for p in paths:
        if not p.is_file():
            print(f"\nFile not found: {p}")
            failures += 1
            continue
        failures += check(p)

    print(f"\n{'All OK' if not failures else f'{failures} failure(s)'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
