"""CLI: python -m logsentinel samples/auth.log samples/access.log [--json out.json]"""
import argparse, json
from .parse import parse_any
from .detect import analyse

ap = argparse.ArgumentParser(); ap.add_argument("files", nargs="+"); ap.add_argument("--json")
a = ap.parse_args()
ev = [e for f in a.files for e in parse_any(open(f, errors="ignore").read())]
r = analyse(ev)
print(f"{r['events']} events (ssh {r['ssh']}, web {r['web']}) · {len(r['findings'])} findings · suspicious IPs: {', '.join(r['bad_ips'])}")
for f in r["findings"]:
    print(f"  {f['severity']:8} {f['rule']:15} {f['ip']:15} {f['title']}  [{f['count']}]  {f['evidence']}")
if a.json:
    json.dump(r["findings"], open(a.json, "w"), indent=2, default=str)
