#!/usr/bin/env python3
"""NetProbe - web portal for network performance and service testing.

  sudo python3 app.py                         # portal on http://0.0.0.0:8080
  sudo python3 app.py --listen 5210           # portal + auto-start test listener
  python3 app.py --server-only --listen 5210  # headless remote endpoint (like iperf -s)
"""
import argparse
import csv
import datetime
import html
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time

from flask import Flask, Response, jsonify, request, send_from_directory

from netprobe import perf, services, trace
from netprobe.db import DB
from netprobe.jobs import JobManager

BASE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__, static_folder=os.path.join(BASE, "static"), static_url_path="/static")
CFG = {"auth": None}
db = None
jobs = None
servers = {}  # port -> PerfServer

HOST_RE = re.compile(r"^[A-Za-z0-9.\-:_]{1,253}$")


def bad(msg, code=400):
    return jsonify({"error": msg}), code


def clean_host(h):
    h = (h or "").strip()
    if not HOST_RE.match(h) or h.startswith("-"):
        raise ValueError("invalid host: %r" % h)
    return h


@app.before_request
def auth():
    if not CFG["auth"]:
        return None
    a = request.authorization
    if a and "%s:%s" % (a.username, a.password) == CFG["auth"]:
        return None
    return Response("Authentication required", 401, {"WWW-Authenticate": 'Basic realm="NetProbe"'})


@app.after_request
def headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    return resp


@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


# ------------------------------------------------------------------ info / server role
def interfaces():
    try:
        out = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=3).stdout
        res = []
        for i in json.loads(out):
            addrs = [a["local"] + "/" + str(a["prefixlen"]) for a in i.get("addr_info", [])
                     if a.get("family") == "inet"]
            res.append({"name": i["ifname"], "state": i.get("operstate"), "mac": i.get("address"),
                        "mtu": i.get("mtu"), "addrs": addrs})
        return res
    except (OSError, ValueError, subprocess.SubprocessError):
        return [{"name": "default", "addrs": [socket.gethostbyname(socket.gethostname())]}]


@app.get("/api/info")
def info():
    return jsonify({
        "hostname": socket.gethostname(), "root": os.geteuid() == 0, "time": time.time(),
        "interfaces": interfaces(), "dns": services.system_dns(),
        "tools": {t: bool(shutil.which(t)) for t in ("iperf3", "traceroute", "tracepath", "ping")},
        "servers": [s.status() for s in servers.values()], "active_jobs": jobs.active(),
        "dscp_classes": perf.DSCP_CLASSES, "default_port": perf.DEFAULT_PORT,
    })


@app.post("/api/server/start")
def server_start():
    p = request.get_json(force=True) or {}
    try:
        port = int(p.get("port", perf.DEFAULT_PORT))
        if port in servers and servers[port].running:
            return bad("listener already running on %d" % port)
        srv = perf.PerfServer(port, p.get("bind") or "0.0.0.0", p.get("proto", "both")).start()
    except (OSError, ValueError) as e:
        return bad(str(e))
    servers[port] = srv
    return jsonify(srv.status())


@app.post("/api/server/stop")
def server_stop():
    port = int((request.get_json(force=True) or {}).get("port", 0))
    srv = servers.pop(port, None)
    if srv:
        srv.stop()
    return jsonify({"stopped": bool(srv)})


@app.get("/api/server/status")
def server_status():
    out = []
    for s in servers.values():
        st = s.status()
        st["sessions"] = [{k: v for k, v in x.items() if k != "_st"} for x in st["sessions"]]
        out.append(st)
    return jsonify(out)


# ------------------------------------------------------------------ test launchers
def launch(kind, subtype, target, fn, params):
    job = jobs.submit(kind, subtype, target, fn, params)
    return jsonify({"job": job.id})


@app.post("/api/perf")
def api_perf():
    p = request.get_json(force=True) or {}
    try:
        p["host"] = clean_host(p.get("host"))
    except ValueError as e:
        return bad(str(e))
    sub = "%s-%s" % (p.get("protocol", "tcp"), p.get("direction", "upload"))
    return launch("perf", sub, p["host"], perf.run_perf, p)


@app.post("/api/qos")
def api_qos():
    p = request.get_json(force=True) or {}
    try:
        p["host"] = clean_host(p.get("host"))
    except ValueError as e:
        return bad(str(e))
    return launch("qos", "dscp", p["host"], perf.run_qos, p)


@app.post("/api/trace")
def api_trace():
    p = request.get_json(force=True) or {}
    try:
        p["host"] = clean_host(p.get("host"))
    except ValueError as e:
        return bad(str(e))
    return launch("trace", p.get("mode", "icmp"), p["host"], trace.run_trace, p)


@app.post("/api/service/<name>")
def api_service(name):
    fn = services.SERVICE_TESTS.get(name)
    if not fn:
        return bad("unknown service test")
    p = request.get_json(force=True) or {}
    target = next((p[k] for k in ("server", "servers", "hosts", "domain", "dcs") if p.get(k)), "")
    if name == "dns" and not target:
        target = services.system_dns()
    for tok in re.split(r"[\s,]+", str(target)):
        if tok and not HOST_RE.match(tok):
            return bad("invalid target: %r" % tok)
    return launch("service", name, str(target)[:200], fn, p)


@app.get("/api/jobs/<jid>")
def job_status(jid):
    j = jobs.get(jid)
    return jsonify(j.to_dict()) if j else bad("no such job", 404)


@app.post("/api/jobs/<jid>/cancel")
def job_cancel(jid):
    j = jobs.get(jid)
    if j:
        j.cancel.set()
    return jsonify({"ok": bool(j)})


# ------------------------------------------------------------------ results / reports
def _range():
    since = request.args.get("since")
    until = request.args.get("until")
    return (float(since) if since else None), (float(until) if until else None)


@app.get("/api/results")
def results():
    since, until = _range()
    return jsonify(db.list(request.args.get("kind") or None, since, until,
                           int(request.args.get("limit", 500)), request.args.get("full") == "1"))


@app.get("/api/results/<int:rid>")
def result(rid):
    r = db.get(rid)
    return jsonify(r) if r else bad("not found", 404)


@app.delete("/api/results/<int:rid>")
def result_delete(rid):
    db.delete(rid)
    return jsonify({"ok": True})


@app.delete("/api/results")
def results_clear():
    db.delete()
    return jsonify({"ok": True})


def _flat(d, prefix=""):
    out = {}
    for k, v in (d or {}).items():
        if isinstance(v, dict):
            out.update(_flat(v, prefix + k + "."))
        elif isinstance(v, list):
            out[prefix + k] = "; ".join(map(str, v))
        else:
            out[prefix + k] = v
    return out


@app.get("/api/export.csv")
def export_csv():
    since, until = _range()
    rows = db.list(request.args.get("kind") or None, since, until, 100000)
    keys = sorted({k for r in rows for k in _flat(r["summary"])})
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "time", "kind", "test", "target", "status", "duration_s"] + keys)
    for r in rows:
        f = _flat(r["summary"])
        w.writerow([r["id"], datetime.datetime.fromtimestamp(r["ts"]).isoformat(timespec="seconds"),
                    r["kind"], r["subtype"], r["target"], r["status"],
                    round(r["duration"] or 0, 2)] + [f.get(k, "") for k in keys])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=netprobe-results.csv"})


@app.get("/api/export.json")
def export_json():
    since, until = _range()
    rows = db.list(request.args.get("kind") or None, since, until, 100000, full=True)
    return Response(json.dumps(rows, indent=1, default=str), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=netprobe-results.json"})


@app.get("/report.html")
def report_html():
    """Self-contained static report (no JS) suitable for e-mail / archiving."""
    since, until = _range()
    rows = db.list(request.args.get("kind") or None, since, until, 5000)
    e = html.escape
    by_kind = {}
    for r in rows:
        k = by_kind.setdefault("%s/%s" % (r["kind"], r["subtype"]), {"n": 0, "pass": 0, "warn": 0, "fail": 0})
        k["n"] += 1
        k[r["status"]] = k.get(r["status"], 0) + 1
    perf_rows = [r for r in rows if r["kind"] == "perf" and r["summary"].get("mbps") is not None]
    mbps = [r["summary"]["mbps"] for r in perf_rows]
    lat = [r["summary"]["avg_ms"] for r in rows if r["kind"] == "service"
           and r["subtype"] == "icmp" and r["summary"].get("avg_ms") is not None]

    def stat(v):
        return "n/a" if not v else "min %.2f / avg %.2f / max %.2f (n=%d)" % (
            min(v), sum(v) / len(v), max(v), len(v))
    fmt_t = lambda t: datetime.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S")  # noqa
    span = "%s to %s" % (fmt_t(rows[-1]["ts"]), fmt_t(rows[0]["ts"])) if rows else "no data"
    out = ["<!DOCTYPE html><html><head><meta charset='utf-8'><title>NetProbe report</title><style>",
           "body{font:13px/1.45 system-ui,sans-serif;color:#191919;margin:32px;max-width:1100px}",
           "h1{font-size:22px;margin:0}h2{font-size:16px;margin-top:28px;border-bottom:1px solid #ddd}",
           "table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:4px 8px;",
           "border-bottom:1px solid #eee;vertical-align:top}th{color:#666;font-weight:600}",
           ".pass{color:#006c10}.warn{color:#8a5a00}.fail{color:#b02a2b}.muted{color:#666}",
           "td.num{font-variant-numeric:tabular-nums}</style></head><body>",
           "<h1>NetProbe network test report</h1>",
           "<p class='muted'>Probe host <b>%s</b> &middot; generated %s &middot; results %s</p>" % (
               e(socket.gethostname()), fmt_t(time.time()), e(span)),
           "<h2>Overview</h2><table><tr><th>Test</th><th>Runs</th><th>Pass</th><th>Warn</th><th>Fail</th></tr>"]
    for k, v in sorted(by_kind.items()):
        out.append("<tr><td>%s</td><td class=num>%d</td><td class='num pass'>%d</td>"
                   "<td class='num warn'>%d</td><td class='num fail'>%d</td></tr>" % (
                       e(k), v["n"], v.get("pass", 0), v.get("warn", 0), v.get("fail", 0)))
    out.append("</table><h2>Key statistics</h2><table>")
    out.append("<tr><td>Throughput (Mbit/s)</td><td>%s</td></tr>" % stat(mbps))
    out.append("<tr><td>ICMP latency (ms)</td><td>%s</td></tr></table>" % stat(lat))
    out.append("<h2>All results</h2><table><tr><th>Time</th><th>Test</th><th>Target</th>"
               "<th>Status</th><th>Summary</th></tr>")
    for r in rows:
        summ = ", ".join("%s=%s" % (k, v) for k, v in _flat(r["summary"]).items() if v not in (None, ""))
        out.append("<tr><td>%s</td><td>%s/%s</td><td>%s</td><td class='%s'>%s</td><td>%s</td></tr>" % (
            fmt_t(r["ts"]), e(r["kind"]), e(r["subtype"] or ""), e(r["target"] or ""),
            e(r["status"]), e(r["status"].upper()), e(summ[:600])))
    out.append("</table></body></html>")
    resp = Response("".join(out), mimetype="text/html")
    if request.args.get("download"):
        resp.headers["Content-Disposition"] = "attachment; filename=netprobe-report.html"
    return resp


# ------------------------------------------------------------------ main
def main():
    global db, jobs
    ap = argparse.ArgumentParser(description="NetProbe network test portal")
    ap.add_argument("--host", default=os.environ.get("NETPROBE_HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("NETPROBE_PORT", 8080)))
    ap.add_argument("--db", default=os.environ.get("NETPROBE_DB", os.path.join(BASE, "data", "netprobe.db")))
    ap.add_argument("--auth", default=os.environ.get("NETPROBE_AUTH"),
                    help="user:password for HTTP basic auth on the portal")
    ap.add_argument("--cert", help="TLS certificate (PEM) to serve the portal over HTTPS")
    ap.add_argument("--key", help="TLS private key (PEM)")
    ap.add_argument("--listen", type=int, metavar="PORT",
                    help="start the TCP+UDP test listener on PORT at startup")
    ap.add_argument("--server-only", action="store_true",
                    help="run only the test listener (no web portal), like 'iperf3 -s'")
    a = ap.parse_args()
    if a.server_only:
        port = a.listen or perf.DEFAULT_PORT
        perf.PerfServer(port).start()
        print("NetProbe listener on tcp/udp %d - Ctrl+C to stop" % port)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            return
    CFG["auth"] = a.auth
    db = DB(a.db)
    jobs = JobManager(db)
    if a.listen:
        servers[a.listen] = perf.PerfServer(a.listen).start()
        print("test listener on tcp/udp %d" % a.listen)
    if os.geteuid() != 0:
        print("note: not running as root - ICMP/traceroute fall back to system binaries,"
              " QoS DSCP marking still works", file=sys.stderr)
    ssl_ctx = (a.cert, a.key) if a.cert and a.key else None
    print("NetProbe portal on %s://%s:%d" % ("https" if ssl_ctx else "http", a.host, a.port))
    app.run(host=a.host, port=a.port, threaded=True, ssl_context=ssl_ctx)


if __name__ == "__main__":
    main()
