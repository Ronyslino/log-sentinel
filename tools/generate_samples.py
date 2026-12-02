"""Generate the reproducible sample logs in samples/ (synthetic, documentation IP ranges only)."""
import random
from datetime import datetime, timedelta

rnd = random.Random(42)
T0 = datetime(2026, 11, 30, 8, 0, 0)
users = ["anna", "marco", "giulia", "deploy", "backup"]
good = [f"192.0.2.{i}" for i in (10, 11, 12)]                   # office (RFC 5737 TEST-NET-1)
lines = []
fmt = lambda t: t.strftime("%b ") + f"{t.day:>2}" + t.strftime(" %H:%M:%S")
for i in range(120):                                             # normal logins
    t = T0 + timedelta(minutes=rnd.randint(0, 600)); u = rnd.choice(users[:3]); ip = rnd.choice(good)
    lines.append((t, f"{fmt(t)} srv-web sshd[{1000+i}]: Accepted publickey for {u} from {ip} port {40000+i} ssh2"))
for i in range(4):                                               # a user mistyping
    t = T0 + timedelta(hours=2, seconds=i * 20)
    lines.append((t, f"{fmt(t)} srv-web sshd[2{i}00]: Failed password for marco from 192.0.2.11 port 5122{i} ssh2"))
bf, t = "203.0.113.50", T0 + timedelta(hours=4)                   # brute force that succeeds
for i in range(60):
    tt = t + timedelta(seconds=i * 3)
    lines.append((tt, f"{fmt(tt)} srv-web sshd[3{i:03d}]: Failed password for deploy from {bf} port {50000+i} ssh2"))
tt = t + timedelta(seconds=200)
lines.append((tt, f"{fmt(tt)} srv-web sshd[3999]: Accepted password for deploy from {bf} port 50999 ssh2"))
sp, t = "198.51.100.23", T0 + timedelta(hours=6)                 # password spraying, invalid users
for i, u in enumerate(["admin", "root", "oracle", "test", "ubuntu", "postgres", "git", "pi"]):
    tt = t + timedelta(seconds=i * 40)
    lines.append((tt, f"{fmt(tt)} srv-web sshd[4{i}00]: Failed password for invalid user {u} from {sp} port 6{i}000 ssh2"))
open("samples/auth.log", "w").write("\n".join(l for _, l in sorted(lines)) + "\n")

web, ua = [], "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
wfmt = lambda t: t.strftime("%d/%b/%Y:%H:%M:%S +0000")
pages = ["/", "/products", "/about", "/contact", "/static/app.css", "/static/app.js", "/api/cart"]
for i in range(1500):
    t = T0 + timedelta(seconds=rnd.randint(0, 36000)); ip = f"192.0.2.{rnd.randint(20, 120)}"
    web.append((t, f'{ip} - - [{wfmt(t)}] "GET {rnd.choice(pages)} HTTP/1.1" 200 {rnd.randint(500, 9000)} "-" "{ua}"'))
sc, t = "203.0.113.77", T0 + timedelta(hours=3)                  # scanner
for i, path in enumerate(["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/admin/", "/backup.zip", "/config.php.bak", "/server-status"] * 4):
    tt = t + timedelta(seconds=i)
    web.append((tt, f'{sc} - - [{wfmt(tt)}] "GET {path} HTTP/1.1" 404 162 "-" "Mozilla/5.0 (compatible; Nikto/2.5.0)"'))
at, t = "198.51.100.66", T0 + timedelta(hours=5)                 # injection attempts
payloads = ["/products?id=1%27%20OR%20%271%27=%271", "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users--",
            "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "/download?file=../../../../etc/passwd", "/ping?host=127.0.0.1;cat%20/etc/shadow"]
for i, pth in enumerate(payloads * 3):
    tt = t + timedelta(seconds=i * 7)
    web.append((tt, f'{at} - - [{wfmt(tt)}] "GET {pth} HTTP/1.1" {500 if i % 4 == 0 else 403} 0 "-" "sqlmap/1.8.11#stable (https://sqlmap.org)"'))
open("samples/access.log", "w").write("\n".join(l for _, l in sorted(web)) + "\n")
print("auth.log", len(lines), "access.log", len(web))
