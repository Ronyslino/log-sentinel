"""Parsers for OpenSSH auth logs and Apache/Nginx combined access logs."""
from __future__ import annotations
import re
from datetime import datetime
from urllib.parse import unquote_plus

SSH = re.compile(r"^(?P<ts>\w{3}\s+\d+ \d\d:\d\d:\d\d) (?P<host>\S+) sshd\[\d+\]: (?P<res>Accepted|Failed) (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+)")
WEB = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]*" (?P<status>\d{3}) (?P<size>\d+|-) "[^"]*" "(?P<ua>[^"]*)"')


def parse_auth(text: str, year: int = 2026) -> list[dict]:
    out = []
    for line in text.splitlines():
        m = SSH.match(line)
        if m:
            d = m.groupdict()
            out.append(dict(kind="ssh", ts=datetime.strptime(f"{year} {' '.join(d['ts'].split())}", "%Y %b %d %H:%M:%S"),
                            ok=d["res"] == "Accepted", user=d["user"], ip=d["ip"], method=d["method"], invalid=bool(d["invalid"]), host=d["host"]))
    return out


def parse_access(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        m = WEB.match(line)
        if m:
            d = m.groupdict()
            out.append(dict(kind="web", ts=datetime.strptime(d["ts"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None), ip=d["ip"],
                            method=d["method"], path=unquote_plus(d["path"]), status=int(d["status"]), ua=d["ua"]))
    return out


def parse_any(text: str) -> list[dict]:
    head = text[:2000]
    return parse_auth(text) if "sshd[" in head else parse_access(text)
