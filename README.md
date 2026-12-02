# log-sentinel — a lightweight tool for security log analysis

![tests](https://github.com/Ronyslino/log-sentinel/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.11%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

Drop in an **OpenSSH `auth.log`** and an **Apache/Nginx access log** and get the attacks that are hiding in them:
brute force (and the login that succeeded after it), password spraying, SQL injection, XSS, path traversal, command
injection, directory scanning and attack tools. Zero dependencies beyond Flask, runs anywhere, no database.

![Analysis](docs/screenshots/analysis.png)

## Detections

| Rule | Severity | Logic |
|---|---|---|
| `SSH-BRUTE` | high | ≥ 10 failed logins from one IP within 5 minutes |
| `SSH-COMPROMISE` | critical | a successful login from an IP that was brute-forcing |
| `SSH-SPRAY` | high | failures against ≥ 5 different accounts from one IP |
| `SSH-INVALID` | medium | repeated logins to non-existent users |
| `WEB-SQLI` / `WEB-CMDI` | critical | SQL / command injection patterns in the URL (decoded) |
| `WEB-XSS` / `WEB-LFI` | high | script injection, `../` traversal, `/etc/passwd` |
| `WEB-PROBE` | medium | requests for `.env`, `.git/`, `wp-login.php`, backups … |
| `WEB-TOOL` | medium | user agents of sqlmap, Nikto, Nmap, Nuclei, gobuster … |
| `WEB-SCAN` | medium | ≥ 20 `404` responses to one IP |

## Architecture

```mermaid
flowchart LR
  A[auth.log] --> P[Parsers<br/>SSH · combined log format]
  W[access.log] --> P
  P --> E[(Normalised events)]
  E --> D[Detections per source IP]
  D --> UI[Web view · IP drill-down · hourly chart]
  D --> J[CLI · JSON export]
```

## Quick start

```bash
git clone https://github.com/Ronyslino/log-sentinel.git
cd log-sentinel
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py                                                   # http://127.0.0.1:5000
python -m logsentinel samples/auth.log samples/access.log       # CLI
python -m logsentinel /var/log/auth.log --json findings.json    # your own server
pytest -q
```

## Try it

1. Open the app: the sample logs are analysed automatically.
2. Click **203.0.113.50** to see 60 failed SSH logins followed by a successful one: a compromised `deploy` account.
3. Upload your own `auth.log` or `access.log` with **Choose files → Analyse**.
4. Regenerate the samples with `python tools/generate_samples.py`, or change the thresholds in `logsentinel/detect.py`.

## Expected results (sample logs)

| Item | Value |
|---|---|
| Events | 1740 (SSH 193 · web 1547) |
| Findings | 11 — 3 critical, 4 high, 4 medium |
| Malicious IPs | 4: `203.0.113.50` (brute force + compromise), `198.51.100.23` (spraying 8 accounts), `198.51.100.66` (sqlmap: SQLi, XSS, LFI, command injection), `203.0.113.77` (Nikto scan) |
| False positives | 0 — the office user who mistyped 4 times is not flagged |

The samples are synthetic and use the documentation IP ranges (RFC 5737).

## Screenshots

![IP drill-down](docs/screenshots/ip-drilldown.png)

## Project structure

```
logsentinel/parse.py    SSH and access-log parsers (URL-decoded paths)
logsentinel/detect.py   detection rules and aggregation
tools/generate_samples.py  reproducible synthetic logs
app.py                  Flask web view
```

## Limitations

- Parses two common formats; journald, Windows event logs and JSON logs are natural additions.
- Pattern-based web detections can be evaded by encoding tricks; they are meant for triage, not as a WAF.

## Author

**Ronys Lino Madeira** — AI & cybersecurity engineer, founder of [TOVSEC](https://tovsec.com). MIT licence.
