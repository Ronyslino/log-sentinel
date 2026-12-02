"""Detections over parsed events. Each finding: rule, severity, ip, title, evidence, count, first, last."""
from __future__ import annotations
import re
from collections import defaultdict, Counter
from datetime import timedelta

WEB_ATTACKS = [("WEB-SQLI", "critical", "SQL injection attempt", re.compile(r"(?i)(\bunion\b.+\bselect\b|'\s*or\s*'?\d|--$|\bsleep\(\d)")),
               ("WEB-XSS", "high", "Cross-site scripting attempt", re.compile(r"(?i)(<script|onerror=|javascript:)")),
               ("WEB-LFI", "high", "Path traversal / local file inclusion", re.compile(r"(\.\./){2,}|/etc/passwd")),
               ("WEB-CMDI", "critical", "Command injection attempt", re.compile(r"[;|`]\s*(cat|id|whoami|wget|curl|bash)\b"))]
PROBES = re.compile(r"^/(\.env|\.git/|wp-login\.php|phpmyadmin|backup\.(zip|tar|sql)|config\.php\.bak|server-status)")
TOOLS = re.compile(r"(?i)(sqlmap|nikto|nmap|masscan|nuclei|gobuster|dirbuster|wpscan)")


def _finding(rule, sev, ip, title, evs, evidence):
    return dict(rule=rule, severity=sev, ip=ip, title=title, count=len(evs), first=min(e["ts"] for e in evs),
                last=max(e["ts"] for e in evs), evidence=evidence)


def ssh(events, bf_count=10, window=timedelta(minutes=5), spray_users=5):
    out, by_ip = [], defaultdict(list)
    for e in sorted(events, key=lambda e: e["ts"]):
        by_ip[e["ip"]].append(e)
    for ip, evs in by_ip.items():
        fails = [e for e in evs if not e["ok"]]
        burst = max((sum(1 for f in fails if a["ts"] <= f["ts"] <= a["ts"] + window) for a in fails), default=0)
        if burst >= bf_count:
            out.append(_finding("SSH-BRUTE", "high", ip, "SSH brute force", fails, f"{len(fails)} failed logins, {burst} within 5 min"))
            win = [e for e in evs if e["ok"] and e["ts"] > fails[0]["ts"]]
            if win:
                out.append(_finding("SSH-COMPROMISE", "critical", ip, "Successful login after brute force", win,
                                    f"user '{win[0]['user']}' logged in with {win[0]['method']} at {win[0]['ts']:%H:%M:%S}"))
        users = {e["user"] for e in fails}
        if len(users) >= spray_users:
            out.append(_finding("SSH-SPRAY", "high", ip, "Password spraying across accounts", fails, f"{len(users)} accounts: {', '.join(sorted(users))}"))
        inv = [e for e in fails if e["invalid"]]
        if len(inv) >= 3 and len(users) < spray_users:
            out.append(_finding("SSH-INVALID", "medium", ip, "Logins to non-existent users", inv, ", ".join(sorted({e['user'] for e in inv}))))
    return out


def web(events, scan_404=20):
    out, by_ip = [], defaultdict(list)
    for e in events:
        by_ip[e["ip"]].append(e)
    for ip, evs in by_ip.items():
        for rid, sev, title, rx in WEB_ATTACKS:
            hits = [e for e in evs if rx.search(e["path"])]
            if hits:
                out.append(_finding(rid, sev, ip, title, hits, hits[0]["path"][:120]))
        probes = [e for e in evs if PROBES.search(e["path"])]
        if probes:
            out.append(_finding("WEB-PROBE", "medium", ip, "Probing for sensitive files", probes, ", ".join(sorted({p['path'] for p in probes}))[:160]))
        tools = [e for e in evs if TOOLS.search(e["ua"])]
        if tools:
            out.append(_finding("WEB-TOOL", "medium", ip, "Attack tool user agent", tools, tools[0]["ua"][:80]))
        e404 = [e for e in evs if e["status"] == 404]
        if len(e404) >= scan_404:
            out.append(_finding("WEB-SCAN", "medium", ip, "Directory scanning (many 404)", e404, f"{len(e404)} not-found responses"))
    return out


def analyse(events):
    s = [e for e in events if e["kind"] == "ssh"]
    w = [e for e in events if e["kind"] == "web"]
    findings = ssh(s) + web(w)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f["severity"]], f["first"]))
    hours = Counter(e["ts"].strftime("%H:00") for e in events)
    bad_ips = {f["ip"] for f in findings}
    return dict(events=len(events), ssh=len(s), web=len(w), findings=findings, hours=dict(sorted(hours.items())),
                top_ips=Counter(e["ip"] for e in events).most_common(8), bad_ips=sorted(bad_ips),
                status=dict(Counter(e["status"] for e in w).most_common()), sev=Counter(f["severity"] for f in findings))
