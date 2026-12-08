from pathlib import Path

from phishguard.email_analysis.parser import parse_file
from phishguard.email_analysis import headers
from phishguard.utils import split_address

SAMPLES = Path(__file__).resolve().parent.parent / "samples test"
INVOICE = SAMPLES / "real email" / "remerciement_ctf.eml"


def test_split_address():
    p = parse_file(INVOICE)
    result = split_address(p.header("from"))
    print("from:", result)

    result = split_address(p.header("reply-to"))
    print("reply-to:", result)


def test_parse_auth_results():
    p = parse_file(INVOICE)
    auth = headers.parse_auth_results(p)
    print("auth:", auth)


def test_first_external_ip():
    p = parse_file(INVOICE)
    ip = headers.first_external_ip(p)
    print("ip:", ip)

def analyse_email():
    p = parse_file(INVOICE)
    auth = headers.parse_auth_results(p)
    findings, meta = headers.analyse(p, auth)
    print("findings:", [f.to_dict() for f in findings])
    print("meta:", meta)

def test_attachment():
    p = parse_file(INVOICE)
    for att in p.attachments:
        print("attachment:", att.filename, att.content_type, att.size, "bytes")


if __name__ == "__main__":
    for t in (#test_parse_auth_results,
              #test_first_external_ip, 
              analyse_email,
              #test_split_address, 
              #test_attachment
              ):
        print(f"\n=== {t.__name__} ===")
        try:
            t()
        except AssertionError as e:
            return_code = 1
            print("AssertionError:", e)