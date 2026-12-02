"""Run: python app.py  ->  http://127.0.0.1:5000"""
import os
from pathlib import Path
from flask import Flask, render_template, request
from logsentinel.parse import parse_any
from logsentinel.detect import analyse

app = Flask(__name__)
SAMPLES = Path(__file__).with_name("samples")


@app.route("/", methods=["GET", "POST"])
def index():
    files = request.files.getlist("logs") if request.method == "POST" else []
    texts = [(f.filename, f.read().decode(errors="ignore")) for f in files if f and f.filename]
    source = "uploaded: " + ", ".join(n for n, _ in texts) if texts else "samples/auth.log + samples/access.log"
    if not texts:
        texts = [(p.name, p.read_text()) for p in sorted(SAMPLES.glob("*.log"))]
    events = [e for _, t in texts for e in parse_any(t)]
    r = analyse(events)
    ip = request.args.get("ip")
    ip_events = sorted([e for e in events if e["ip"] == ip], key=lambda e: e["ts"])[:300] if ip else None
    return render_template("index.html", r=r, source=source, ip=ip, ip_events=ip_events, peak=max(r["hours"].values() or [1]))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
