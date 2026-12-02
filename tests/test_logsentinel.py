from pathlib import Path
from logsentinel.parse import parse_auth, parse_access, parse_any
from logsentinel.detect import analyse

S = Path(__file__).resolve().parents[1] / "samples"


def run():
    return analyse(parse_any((S / "auth.log").read_text()) + parse_any((S / "access.log").read_text()))


def test_sample_counts():
    r = run()
    assert r["ssh"] == 193 and r["web"] == 1547 and len(r["findings"]) == 11
    assert r["bad_ips"] == ["198.51.100.23", "198.51.100.66", "203.0.113.50", "203.0.113.77"]


def test_compromise_after_bruteforce():
    rules = {(f["rule"], f["ip"]) for f in run()["findings"]}
    assert ("SSH-COMPROMISE", "203.0.113.50") in rules and ("SSH-SPRAY", "198.51.100.23") in rules


def test_office_typos_not_flagged():
    assert all(not f["ip"].startswith("192.0.2.") for f in run()["findings"])


def test_parsers():
    a = parse_auth("Nov 30 12:00:00 h sshd[1]: Failed password for invalid user admin from 10.0.0.1 port 22 ssh2")
    assert a[0]["invalid"] and a[0]["user"] == "admin" and not a[0]["ok"]
    w = parse_access('10.0.0.2 - - [30/Nov/2026:10:00:00 +0000] "GET /a?x=%3Cscript%3E HTTP/1.1" 403 0 "-" "curl/8"')
    assert w[0]["path"] == "/a?x=<script>" and w[0]["status"] == 403
