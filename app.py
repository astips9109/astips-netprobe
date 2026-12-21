#!/usr/bin/env python3
# Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved.
# Proprietary and confidential. Unauthorized copying, distribution or use is prohibited.
"""AST-IP NetProbe - web portal for network performance, service and path monitoring.

  sudo python3 app.py                               # portal on http://0.0.0.0:8080
  sudo python3 app.py --listen 5210                 # portal + test listener
  sudo python3 app.py --agent-token <secret>        # also accept tests from a central portal
  python3 app.py --server-only --listen 5210        # headless far-end endpoint (like iperf -s)
"""
import argparse
import base64
import csv
import datetime
import hmac
import html
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time

from flask import Flask, Response, jsonify, request, send_from_directory

from netprobe import COPYRIGHT, DISCLAIMER, PRODUCT, __version__, agents, ai, infra, pcap, perf, services, simulate, trace, update
from netprobe.alerts import AlertEngine
from netprobe.db import DB
from netprobe.jobs import JobManager

BASE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__, static_folder=os.path.join(BASE, "static"), static_url_path="/static")
CFG = {"auth": None, "agent_token": None, "mcp_token": None}
db = jobs = alerts = None
servers = {}  # port -> PerfServer
SIM = {"sim": None, "cert_dir": os.path.join(BASE, "data")}  # service simulator
running_monitors = {}  # monitor_id -> job
UPD = {"u": None}  # software updater

HOST_RE = re.compile(r"^[A-Za-z0-9.\-:_]{1,253}$")
URL_RE = re.compile(r"^(https?://)?[A-Za-z0-9.\-:_\[\]]+(/[^\s]*)?$")


def bad(msg, code=400):
    return jsonify({"error": msg}), code


def clean_host(h):
    h = (h or "").strip()
    if not HOST_RE.match(h) or h.startswith("-"):
        raise ValueError("invalid host: %r" % h)
    return h


# ------------------------------------------------------------------ auth
@app.before_request
def auth():
    if request.path.startswith("/static/") or request.path == "/mcp":
        return None  # /mcp checks its own bearer token
    hdr = request.headers.get("Authorization", "")
    if CFG["agent_token"] and hdr.startswith("Bearer ") and request.path.startswith("/api/"):
        if hmac.compare_digest(hdr[7:].strip(), CFG["agent_token"]):
            return None
        return bad("invalid agent token", 401)
    if not CFG["auth"]:
        return None
    a = request.authorization
    if a and a.type == "basic" and hmac.compare_digest("%s:%s" % (a.username, a.password), CFG["auth"]):
        return None
    return Response("Authentication required", 401, {"WWW-Authenticate": 'Basic realm="AST-IP NetProbe"'})


@app.after_request
def headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Powered-By"] = PRODUCT
    return resp


@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


# ------------------------------------------------------------------ test dispatcher
def prepare(endpoint, p):
    """endpoint (perf | qos | trace | service/<name>) + payload -> (kind, subtype, target, fn)."""
    if endpoint == "perf":
        p["host"] = clean_host(p.get("host"))
        return "perf", "%s-%s" % (p.get("protocol", "tcp"), p.get("direction", "upload")), p["host"], perf.run_perf
    if endpoint == "qos":
        p["host"] = clean_host(p.get("host"))
        return "qos", "dscp", p["host"], perf.run_qos
    if endpoint == "trace":
        p["host"] = clean_host(p.get("host"))
        return "trace", p.get("mode", "icmp"), p["host"], trace.run_trace
    if endpoint == "capture":
        if not pcap.IFACE_RE.match(str(p.get("interface") or "any")):
            raise ValueError("invalid interface name")
        if not pcap.BPF_RE.match(str(p.get("bpf") or "")):
            raise ValueError("invalid characters in capture filter")
        p["workdir"] = SIM["cert_dir"]
        return "pcap", "capture", "%s %ss" % (p.get("interface") or "any", p.get("seconds", 30)), pcap.capture
    if endpoint.startswith("service/"):
        name = endpoint.split("/", 1)[1]
        fn = services.SERVICE_TESTS.get(name) or infra.TESTS.get(name)
        if not fn:
            raise ValueError("unknown service test")
        target = next((p[k] for k in ("server", "servers", "hosts", "urls", "domain", "dcs") if p.get(k)), "")
        if name == "dns" and not target:
            target = services.system_dns()
        if name == "dhcp" and p.get("mode") == "broadcast":
            target = str(p.get("interface") or "")
            if not infra.IFACE_RE.match(target):
                raise ValueError("invalid interface name")
            return "service", name, "broadcast on " + target, fn
        for tok in re.split(r"[\s,]+", str(target)):
            if tok and not (URL_RE.match(tok) if name == "http" else HOST_RE.match(tok)):
                raise ValueError("invalid target: %r" % tok)
        return "service", name, str(target)[:200], fn
    raise ValueError("unknown test endpoint")


def launch(endpoint, payload, agent_id=None, monitor_id=None):
    # empty form fields (hidden or left blank) mean "use the default"
    payload = {k: v for k, v in (payload or {}).items() if v is not None and v != ""}
    payload.pop("agent", None)
    kind, subtype, target, fn = prepare(endpoint, payload)
    if agent_id:
        rows = db.q("SELECT * FROM agents WHERE id=?", (int(agent_id),))
        if not rows:
            raise ValueError("unknown agent")
        ag = rows[0]

        def fn_remote(job, **params):
            return agents.remote_run(job, ag, endpoint, params)
        return jobs.submit(kind, subtype, target, fn_remote, payload, agent=ag["name"], monitor_id=monitor_id)
    return jobs.submit(kind, subtype, target, fn, payload, monitor_id=monitor_id)


def start_from_request(endpoint):
    p = request.get_json(force=True) or {}
    try:
        job = launch(endpoint, p, p.get("agent") or None)
    except ValueError as e:
        return bad(str(e))
    return jsonify({"job": job.id})


@app.post("/api/perf")
def api_perf():
    return start_from_request("perf")


@app.post("/api/qos")
def api_qos():
    return start_from_request("qos")


@app.post("/api/trace")
def api_trace():
    return start_from_request("trace")


@app.post("/api/capture")
def api_capture():
    return start_from_request("capture")


@app.post("/api/service/<name>")
def api_service(name):
    return start_from_request("service/" + name)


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


# ------------------------------------------------------------------ post-processing hook
def on_result(r):
    if r and r.get("monitor_id"):
        db.x("UPDATE monitors SET last_status=?, last_result_id=? WHERE id=?",
             (r["status"], r["id"], r["monitor_id"]))
        # alerting applies to scheduled monitors; ad-hoc runs are troubleshooting
        alerts.evaluate(r)


# ------------------------------------------------------------------ scheduler (monitors)
def scheduler_loop():
    last_purge = 0
    while True:
        time.sleep(5)
        try:
            now = time.time()
            for m in db.q("SELECT * FROM monitors WHERE enabled=1"):
                j = running_monitors.get(m["id"])
                if j and j.status == "running":
                    continue
                if now - (m["last_run"] or 0) < m["interval_s"]:
                    continue
                db.x("UPDATE monitors SET last_run=? WHERE id=?", (now, m["id"]))
                try:
                    running_monitors[m["id"]] = launch(m["endpoint"], json.loads(m["payload"]),
                                                       m["agent_id"], m["id"])
                except ValueError as e:
                    db.x("UPDATE monitors SET last_status=? WHERE id=?", ("error: %s" % e, m["id"]))
            if now - last_purge > 3600:
                days = float(db.setting("retention_days", 90) or 90)
                db.purge(now - days * 86400)
                last_purge = now
        except Exception as e:  # noqa - scheduler must never die
            print("scheduler error:", e, file=sys.stderr)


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
    return jsonify(info_dict())


def info_dict():
    return ({
        "product": PRODUCT, "version": __version__, "copyright": COPYRIGHT, "disclaimer": DISCLAIMER,
        "hostname": socket.gethostname(), "root": os.geteuid() == 0, "time": time.time(),
        "interfaces": interfaces(), "dns": services.system_dns(),
        "tools": {t: bool(shutil.which(t)) for t in ("iperf3", "traceroute", "tracepath", "ping")},
        "servers": [{k: v for k, v in s.status().items() if k != "sessions"} for s in servers.values()],
        "active_jobs": [{k: j[k] for k in ("id", "kind", "subtype", "target", "agent")} for j in jobs.active()],
        "dscp_classes": perf.DSCP_CLASSES, "default_port": perf.DEFAULT_PORT,
        "agent_mode": bool(CFG["agent_token"]),
        "active_alerts": db.q("SELECT COUNT(*) n FROM alerts WHERE state='active'")[0]["n"],
        "ai_enabled": bool(db.setting("ai_enabled", False)),
        "ai_tests": bool(db.setting("ai_allow_tests", False)),
        "update_available": _update_available(),
    })


@app.post("/api/server/start")
def server_start():
    p = request.get_json(force=True) or {}
    try:
        ports = perf.port_list(str(p.get("port") or perf.DEFAULT_PORT))
        started, errors = [], []
        for port in ports:
            if port in servers and servers[port].running:
                errors.append("%d: already running" % port)
                continue
            try:
                servers[port] = perf.PerfServer(port, p.get("bind") or "0.0.0.0", p.get("proto", "both")).start()
                started.append(port)
            except OSError as e:
                errors.append("%d: %s" % (port, e.strerror or e))
    except ValueError as e:
        return bad(str(e))
    if not started:
        return bad("no listener started - " + "; ".join(errors[:5]))
    return jsonify({"started": started, "errors": errors})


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


# ------------------------------------------------------------------ PCAP analyzer
MAX_PCAP = 512 * 1024 * 1024


@app.post("/api/pcap")
def pcap_upload():
    f = request.files.get("file")
    if not f or not f.filename:
        return bad("choose a .pcap / .pcapng file")
    name = os.path.basename(f.filename)[:120]
    os.makedirs(SIM["cert_dir"], exist_ok=True)
    path = os.path.join(SIM["cert_dir"], "upload-%d-%d.pcap" % (os.getpid(), int(time.time() * 1000)))
    old = os.umask(0o077)
    try:
        size = 0
        with open(path, "wb") as out:
            while True:
                chunk = f.stream.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_PCAP:
                    raise ValueError("capture larger than %d MB" % (MAX_PCAP // 1024 // 1024))
                out.write(chunk)
    except (ValueError, OSError) as e:
        try:
            os.remove(path)
        except OSError:
            pass
        return bad(str(e))
    finally:
        os.umask(old)
    job = jobs.submit("pcap", "file", name, pcap.analyze_file, {"path": path, "name": name})
    return jsonify({"job": job.id})


# ------------------------------------------------------------------ service simulator
def _agent_or_none():
    aid = request.args.get("agent") or (request.get_json(silent=True) or {}).get("agent")
    if not aid:
        return None
    rows = db.q("SELECT * FROM agents WHERE id=?", (int(aid),))
    if not rows:
        raise ValueError("unknown agent")
    return rows[0]


def sim_start(cfg):
    if SIM["sim"] and SIM["sim"].running:
        SIM["sim"].stop()
        time.sleep(1.2)  # let listener threads release their ports
    SIM["sim"] = simulate.Simulator(cert_dir=SIM["cert_dir"], **cfg).start()
    return SIM["sim"]


@app.get("/api/simulator")
def simulator_status():
    try:
        ag = _agent_or_none()
        if ag:
            return jsonify(agents.call(ag, "GET", "/api/simulator"))
    except (ValueError, RuntimeError) as e:
        return bad(str(e), 502)
    s = SIM["sim"]
    return jsonify(s.status() if s else {"running": False, "listeners": [], "events": []})


@app.post("/api/simulator/start")
def simulator_start():
    p = dict(request.get_json(force=True) or {})
    try:
        ag = _agent_or_none()
        if ag:
            p.pop("agent", None)
            return jsonify(agents.call(ag, "POST", "/api/simulator/start", p, timeout=90))
        cfg = simulate.parse_config(p)
    except (ValueError, RuntimeError) as e:
        return bad(str(e))
    return jsonify(sim_start(cfg).status())


@app.post("/api/simulator/stop")
def simulator_stop():
    try:
        ag = _agent_or_none()
        if ag:
            return jsonify(agents.call(ag, "POST", "/api/simulator/stop", {}))
    except (ValueError, RuntimeError) as e:
        return bad(str(e), 502)
    if SIM["sim"]:
        SIM["sim"].stop()
    return jsonify({"stopped": True})


# ------------------------------------------------------------------ monitors
def _monitor_out(m):
    m = dict(m)
    m["payload"] = json.loads(m["payload"])
    for k in ("secret", "password", "community"):
        if m["payload"].get(k):
            m["payload"][k] = "******"
    m["running"] = bool(running_monitors.get(m["id"]) and running_monitors[m["id"]].status == "running")
    if m["agent_id"]:
        a = db.q("SELECT name FROM agents WHERE id=?", (m["agent_id"],))
        m["agent"] = a[0]["name"] if a else "(deleted agent)"
    if m["last_result_id"]:
        r = db.get(m["last_result_id"])
        m["last_summary"] = r["summary"] if r else None
    return m


@app.get("/api/monitors")
def monitors_list():
    return jsonify([_monitor_out(m) for m in db.q("SELECT * FROM monitors ORDER BY name")])


@app.post("/api/monitors")
def monitors_create():
    p = request.get_json(force=True) or {}
    payload = dict(p.get("payload") or {})
    try:
        kind, subtype, target, _fn = prepare(p.get("endpoint", ""), payload)
        interval = max(60, int(p.get("interval_s", 300)))
    except (ValueError, TypeError) as e:
        return bad(str(e))
    payload.pop("agent", None)
    mid = db.x("INSERT INTO monitors(name,endpoint,payload,interval_s,agent_id,enabled,created,kind,subtype,target)"
               " VALUES (?,?,?,?,?,1,?,?,?,?)",
               ((p.get("name") or "%s %s" % (subtype, target))[:120], p["endpoint"], json.dumps(payload),
                interval, p.get("agent_id") or None, time.time(), kind, subtype, target))
    return jsonify({"id": mid})


@app.patch("/api/monitors/<int:mid>")
def monitors_update(mid):
    p = request.get_json(force=True) or {}
    if "enabled" in p:
        db.x("UPDATE monitors SET enabled=? WHERE id=?", (1 if p["enabled"] else 0, mid))
    if "interval_s" in p:
        db.x("UPDATE monitors SET interval_s=? WHERE id=?", (max(60, int(p["interval_s"])), mid))
    if "name" in p:
        db.x("UPDATE monitors SET name=? WHERE id=?", (str(p["name"])[:120], mid))
    return jsonify({"ok": True})


@app.delete("/api/monitors/<int:mid>")
def monitors_delete(mid):
    db.x("DELETE FROM monitors WHERE id=?", (mid,))
    db.x("DELETE FROM rules WHERE monitor_id=?", (mid,))
    return jsonify({"ok": True})


@app.post("/api/monitors/<int:mid>/run")
def monitors_run(mid):
    rows = db.q("SELECT * FROM monitors WHERE id=?", (mid,))
    if not rows:
        return bad("not found", 404)
    m = rows[0]
    j = running_monitors.get(mid)
    if j and j.status == "running":
        return jsonify({"job": j.id})
    db.x("UPDATE monitors SET last_run=? WHERE id=?", (time.time(), mid))
    try:
        running_monitors[mid] = launch(m["endpoint"], json.loads(m["payload"]), m["agent_id"], mid)
    except ValueError as e:
        return bad(str(e))
    return jsonify({"job": running_monitors[mid].id})


# ------------------------------------------------------------------ alerts / rules / settings
@app.get("/api/alerts")
def alerts_list():
    state = request.args.get("state")
    q, args = "SELECT * FROM alerts", []
    if state:
        q += " WHERE state=?"
        args.append(state)
    q += " ORDER BY last_ts DESC LIMIT ?"
    args.append(int(request.args.get("limit", 500)))
    return jsonify(db.q(q, args))


@app.post("/api/alerts/<int:aid>/clear")
def alerts_clear(aid):
    db.x("UPDATE alerts SET state='cleared', cleared_ts=? WHERE id=? AND state='active'", (time.time(), aid))
    return jsonify({"ok": True})


@app.get("/api/rules")
def rules_list():
    return jsonify(db.q("SELECT * FROM rules ORDER BY id"))


@app.post("/api/rules")
def rules_create():
    p = request.get_json(force=True) or {}
    if p.get("condition") not in ("status_fail", "status_not_pass", "metric", "path_change"):
        return bad("invalid condition")
    if p["condition"] == "metric" and (not p.get("metric") or p.get("op") not in (">", ">=", "<", "<=", "==", "!=")):
        return bad("metric rules need a metric and operator")
    if p.get("webhook") and not str(p["webhook"]).startswith(("http://", "https://")):
        return bad("webhook must be an http(s) URL")
    rid = db.x("INSERT INTO rules(name,kind,subtype,monitor_id,condition,metric,op,threshold,severity,webhook,enabled)"
               " VALUES (?,?,?,?,?,?,?,?,?,?,1)",
               ((p.get("name") or "rule")[:120], p.get("kind") or None, p.get("subtype") or None,
                p.get("monitor_id") or None, p["condition"], p.get("metric") or None, p.get("op") or None,
                float(p["threshold"]) if p.get("threshold") not in (None, "") else None,
                p.get("severity") if p.get("severity") in ("critical", "warning", "info") else "warning",
                p.get("webhook") or None))
    return jsonify({"id": rid})


@app.patch("/api/rules/<int:rid>")
def rules_update(rid):
    p = request.get_json(force=True) or {}
    if "enabled" in p:
        db.x("UPDATE rules SET enabled=? WHERE id=?", (1 if p["enabled"] else 0, rid))
    return jsonify({"ok": True})


@app.delete("/api/rules/<int:rid>")
def rules_delete(rid):
    db.x("DELETE FROM rules WHERE id=?", (rid,))
    return jsonify({"ok": True})


SETTING_KEYS = {"webhook_url": str, "syslog_host": str, "syslog_port": int, "retention_days": float,
                "ai_enabled": bool, "ai_allow_tests": bool, "ai_model": str, "update_auto_check": bool}


@app.get("/api/settings")
def settings_get():
    out = {k: db.setting(k) for k in SETTING_KEYS}
    out["ai_model"] = out["ai_model"] or ai.DEFAULT_MODEL
    out["ai_key_set"] = bool(db.setting("anthropic_api_key") or os.environ.get("ANTHROPIC_API_KEY"))
    out["ai_key_source"] = "settings" if db.setting("anthropic_api_key") else (
        "environment" if os.environ.get("ANTHROPIC_API_KEY") else None)
    out["mcp_enabled"] = bool(db.setting("mcp_token_hash") or CFG["mcp_token"])
    out["ai_sdk"] = importlib.util.find_spec("anthropic") is not None
    out["update_auto_check"] = db.setting("update_auto_check", True) is not False
    return jsonify(out)


@app.post("/api/settings")
def settings_set():
    p = request.get_json(force=True) or {}
    if "anthropic_api_key" in p:
        key = str(p["anthropic_api_key"] or "").strip()
        if len(key) > 300 or any(c.isspace() for c in key):
            return bad("that does not look like an API key")
        db.set_setting("anthropic_api_key", key or None)
    for k, typ in SETTING_KEYS.items():
        if k in p:
            v = p[k]
            if typ is bool:
                db.set_setting(k, bool(v) and v not in ("false", "0"))
                continue
            if k == "ai_model" and v and not re.match(r"^[a-z0-9.\-]{3,64}$", str(v)):
                return bad("invalid model id")
            if v in ("", None):
                db.set_setting(k, None)
                continue
            if k == "webhook_url" and not str(v).startswith(("http://", "https://")):
                return bad("webhook must be an http(s) URL")
            if k == "syslog_host" and not HOST_RE.match(str(v)):
                return bad("invalid syslog host")
            try:
                db.set_setting(k, typ(v))
            except ValueError:
                return bad("invalid value for %s" % k)
    return jsonify({"ok": True})


@app.post("/api/settings/test-notify")
def settings_test():
    alerts.notifier.test()
    return jsonify({"ok": True})


# ------------------------------------------------------------------ AI integration
TOOLBOX = None


def _ai_ready():
    if not db.setting("ai_enabled", False):
        raise PermissionError("AI analysis is turned off (Settings > AI)")
    return db.setting("anthropic_api_key") or None, db.setting("ai_model") or ai.DEFAULT_MODEL


@app.post("/api/ai/analyze")
def ai_analyze():
    p = request.get_json(force=True) or {}
    try:
        key, model = _ai_ready()
        r = db.get(int(p.get("result_id", 0)))
        if not r:
            return bad("no such result", 404)
        return jsonify(ai.analyze_result(key, model, r, str(p.get("question") or "")[:2000]))
    except PermissionError as e:
        return bad(str(e), 403)
    except (RuntimeError, ValueError) as e:
        return bad(str(e), 502)


@app.post("/api/ai/chat")
def ai_chat():
    p = request.get_json(force=True) or {}
    try:
        key, model = _ai_ready()
    except PermissionError as e:
        return bad(str(e), 403)
    hist = p.get("messages") or []
    if not hist or not isinstance(hist, list):
        return bad("empty conversation")
    st = ai.start_chat(key, model, hist[-30:], TOOLBOX)
    return jsonify({"id": st["id"]})


@app.get("/api/ai/chat/<cid>")
def ai_chat_status(cid):
    st = ai.CHATS.get(cid)
    return jsonify(st) if st else bad("no such conversation", 404)


@app.get("/api/ai/log")
def ai_log():
    return jsonify(TOOLBOX.log[::-1][:100])


@app.post("/api/mcp/token")
def mcp_token_new():
    tok = "npmcp_" + secrets.token_urlsafe(32)
    db.set_setting("mcp_token_hash", ai.token_hash(tok))
    return jsonify({"token": tok, "url": request.host_url.rstrip("/") + "/mcp"})


@app.delete("/api/mcp/token")
def mcp_token_revoke():
    db.set_setting("mcp_token_hash", None)
    return jsonify({"ok": True})


@app.route("/mcp", methods=["GET", "POST", "DELETE"])
def mcp_endpoint():
    origin = request.headers.get("Origin")
    if origin and origin.rstrip("/") != request.host_url.rstrip("/"):
        return bad("cross-origin MCP requests are not allowed", 403)
    if not ai.mcp_auth_ok(request.headers.get("Authorization", ""), db.setting("mcp_token_hash"),
                          CFG["mcp_token"]):
        return Response(json.dumps({"error": "MCP access needs a valid bearer token"}), 401,
                        {"WWW-Authenticate": 'Bearer realm="AST-IP NetProbe MCP"',
                         "Content-Type": "application/json"})
    if request.method != "POST":
        return Response("", 405, {"Allow": "POST"})
    try:
        body = json.loads(request.get_data() or b"null")
    except ValueError:
        return jsonify({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}), 400
    msgs = body if isinstance(body, list) else [body]
    out = [r for r in (ai.mcp_handle(m, TOOLBOX, PRODUCT, __version__) for m in msgs) if r is not None]
    if not out:
        return Response("", 202)
    return jsonify(out if isinstance(body, list) else out[0])


# ------------------------------------------------------------------ agents
@app.get("/api/agents")
def agents_list():
    rows = db.q("SELECT id,name,url,verify_tls,created,last_seen,last_info FROM agents ORDER BY name")
    for r in rows:
        r["last_info"] = json.loads(r["last_info"]) if r["last_info"] else None
    return jsonify(rows)


@app.post("/api/agents")
def agents_create():
    p = request.get_json(force=True) or {}
    url = str(p.get("url", "")).strip().rstrip("/")
    if not url.startswith(("http://", "https://")) or not URL_RE.match(url):
        return bad("agent URL must be http(s)://host:port")
    if not p.get("name") or not p.get("token"):
        return bad("name and token are required")
    aid = db.x("INSERT INTO agents(name,url,token,verify_tls,created) VALUES (?,?,?,?,?)",
               (str(p["name"])[:60], url, str(p["token"]), 1 if p.get("verify_tls", True) else 0, time.time()))
    return jsonify({"id": aid})


@app.delete("/api/agents/<int:aid>")
def agents_delete(aid):
    db.x("DELETE FROM agents WHERE id=?", (aid,))
    db.x("UPDATE monitors SET enabled=0 WHERE agent_id=?", (aid,))
    return jsonify({"ok": True})


@app.post("/api/agents/<int:aid>/check")
def agents_check(aid):
    rows = db.q("SELECT * FROM agents WHERE id=?", (aid,))
    if not rows:
        return bad("not found", 404)
    try:
        t0 = time.time()
        i = agents.call(rows[0], "GET", "/api/info", timeout=8)
        info_ = {k: i.get(k) for k in ("hostname", "version", "root", "tools", "agent_mode")}
        info_["latency_ms"] = round((time.time() - t0) * 1000, 1)
        info_["interfaces"] = [x for x in i.get("interfaces", []) if x.get("addrs") and x["name"] != "lo"]
        db.x("UPDATE agents SET last_seen=?, last_info=? WHERE id=?", (time.time(), json.dumps(info_), aid))
        return jsonify({"ok": True, "info": info_})
    except RuntimeError as e:
        return jsonify({"ok": False, "error": str(e)})


# ------------------------------------------------------------------ software update
def _update_available():
    u = UPD["u"]
    last = u.last if u else None
    return last["latest"] if last and last.get("available") else None


def _upload_allowed():
    """Installing an uploaded archive runs its code: only for an authenticated portal user, the central
    portal (agent token), or someone on this probe itself."""
    hdr = request.headers.get("Authorization", "")
    agent_ok = bool(CFG["agent_token"]) and hdr.startswith("Bearer ") and hmac.compare_digest(
        hdr[7:].strip(), CFG["agent_token"])
    return bool(CFG["auth"] or agent_ok or request.remote_addr in ("127.0.0.1", "::1"))


def _agent_status(ag):
    s = agents.call(ag, "GET", "/api/update", timeout=10)
    s["agent"] = ag["name"]
    return s


@app.get("/api/update")
def update_status():
    u = UPD["u"]
    try:
        ag = _agent_or_none()
        if ag:
            return jsonify(_agent_status(ag))
    except (ValueError, RuntimeError) as e:
        return bad(str(e), 502)
    if request.args.get("refresh"):
        u.check()
    out = u.status()
    out["auto_check"] = db.setting("update_auto_check", True) is not False
    out["upload_allowed"] = _upload_allowed()
    return jsonify(out)


def _cached_release(u):
    """Download the release the portal found once and keep it, to push to every agent."""
    last = u.last or {}
    if not last.get("latest") or last.get("error"):
        raise RuntimeError("check for updates first")
    path = os.path.join(u.backup_dir, "release-%s.tar.gz" % last["latest"])
    if not os.path.exists(path):
        for n in os.listdir(u.backup_dir) if os.path.isdir(u.backup_dir) else []:
            if n.startswith("release-"):
                os.unlink(os.path.join(u.backup_dir, n))
        tmp = u.download(last, log=False)
        os.replace(tmp, path)
    return last["latest"], path


@app.post("/api/update/start")
def update_start():
    p = request.get_json(force=True) or {}
    u = UPD["u"]
    try:
        ag = _agent_or_none()
        if ag:
            # the portal downloads the release once and pushes it, so agents need no internet access
            ver, path = _cached_release(u)
            cur = _agent_status(ag).get("current")
            if cur and not update.is_newer(ver, cur):
                return bad("agent %s already runs v%s" % (ag["name"], cur))
            return jsonify(agents.upload(ag, path, "netprobe-%s.tar.gz" % ver))
        return jsonify(u.start(p.get("version")))
    except (ValueError, RuntimeError, OSError) as e:
        return bad(str(e))


@app.post("/api/update/upload")
def update_upload():
    if not _upload_allowed():
        return bad("offline upgrades are only accepted when the portal has a login (--auth) or from this "
                   "probe itself", 403)
    f = request.files.get("file")
    if not f or not f.filename or not f.filename.endswith((".tar.gz", ".tgz", ".zip")):
        return bad("choose a NetProbe release archive (.tar.gz or .zip)")
    u = UPD["u"]
    os.makedirs(u.backup_dir, mode=0o700, exist_ok=True)
    path = os.path.join(u.backup_dir, "upload-%d%s" % (time.time() * 1000, ".zip" if f.filename.endswith(".zip")
                                                       else ".tar.gz"))
    try:
        size = 0
        with open(path, "wb") as out:
            while True:
                chunk = f.stream.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > update.MAX_ARCHIVE:
                    raise ValueError("archive larger than %d MB" % (update.MAX_ARCHIVE // 2 ** 20))
                out.write(chunk)
        state = u.install_file(path)
    except (ValueError, RuntimeError, OSError) as e:
        if os.path.exists(path):
            os.unlink(path)
        return bad(str(e))
    threading.Thread(target=_remove_when_done, args=(u, path), daemon=True).start()
    return jsonify(state)


def _remove_when_done(u, path):
    while u.state["status"] == "running":
        time.sleep(1)
    try:
        os.unlink(path)
    except OSError:
        pass


@app.post("/api/update/rollback")
def update_rollback():
    p = request.get_json(force=True) or {}
    try:
        return jsonify(UPD["u"].restore(str(p.get("name", ""))))
    except (ValueError, RuntimeError) as e:
        return bad(str(e))


def update_loop():
    time.sleep(60)
    while True:
        if db.setting("update_auto_check", True) is not False:
            r = UPD["u"].check()
            if r.get("available"):
                print("update: %s v%s is available (running v%s)" % (PRODUCT, r["latest"], __version__))
        time.sleep(24 * 3600)


# ------------------------------------------------------------------ results / reports
def _range():
    since, until = request.args.get("since"), request.args.get("until")
    return (float(since) if since else None), (float(until) if until else None)


@app.get("/api/results")
def results():
    since, until = _range()
    return jsonify(db.list(request.args.get("kind") or None, since, until,
                           int(request.args.get("limit", 500)), request.args.get("full") == "1",
                           monitor_id=request.args.get("monitor_id") or None,
                           subtype=request.args.get("subtype") or None))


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
    w.writerow(["# %s - %s" % (PRODUCT, COPYRIGHT)])
    w.writerow(["id", "time", "kind", "test", "target", "agent", "monitor_id", "status", "duration_s"] + keys)
    for r in rows:
        f = _flat(r["summary"])
        w.writerow([r["id"], datetime.datetime.fromtimestamp(r["ts"]).isoformat(timespec="seconds"),
                    r["kind"], r["subtype"], r["target"], r["agent"] or "local", r["monitor_id"] or "",
                    r["status"], round(r["duration"] or 0, 2)] + [f.get(k, "") for k in keys])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=netprobe-results.csv"})


@app.get("/api/export.json")
def export_json():
    since, until = _range()
    rows = db.list(request.args.get("kind") or None, since, until, 100000, full=True)
    doc = {"product": PRODUCT, "version": __version__, "copyright": COPYRIGHT,
           "generated": time.time(), "results": rows}
    return Response(json.dumps(doc, indent=1, default=str), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=netprobe-results.json"})


def _logo_data_uri():
    try:
        with open(os.path.join(app.static_folder, "logo.png"), "rb") as f:
            return "data:image/png;base64," + base64.b64encode(f.read()).decode()
    except OSError:
        return ""


@app.get("/report.html")
def report_html():
    """Self-contained, branded static report (no JS) for e-mail / archiving."""
    since, until = _range()
    rows = db.list(request.args.get("kind") or None, since, until, 5000)
    e = html.escape
    by_kind = {}
    for r in rows:
        k = by_kind.setdefault("%s/%s" % (r["kind"], r["subtype"]), {"n": 0, "pass": 0, "warn": 0, "fail": 0})
        k["n"] += 1
        k[r["status"]] = k.get(r["status"], 0) + 1
    mbps = [r["summary"]["mbps"] for r in rows if r["kind"] == "perf" and r["summary"].get("mbps") is not None]
    lat = [r["summary"]["avg_ms"] for r in rows if r["subtype"] == "icmp" and r["summary"].get("avg_ms") is not None]
    http_ms = [r["summary"]["avg_total_ms"] for r in rows if r["subtype"] == "http"
               and r["summary"].get("avg_total_ms") is not None]
    mos_v = [r["summary"]["min_mos"] for r in rows if r["summary"].get("min_mos") is not None]
    act = db.q("SELECT * FROM alerts WHERE state='active' ORDER BY severity, last_ts DESC")
    mons = db.q("SELECT * FROM monitors ORDER BY name")

    def stat(v, d=2):
        return "n/a" if not v else ("min %.*f / avg %.*f / max %.*f (n=%d)" % (d, min(v), d, sum(v) / len(v), d, max(v), len(v)))
    fmt_t = lambda t: datetime.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S") if t else "-"  # noqa
    span = "%s to %s" % (fmt_t(rows[-1]["ts"]), fmt_t(rows[0]["ts"])) if rows else "no data"
    out = ["<!DOCTYPE html><html><head><meta charset='utf-8'><title>%s report</title><style>" % e(PRODUCT),
           "body{font:13px/1.45 system-ui,sans-serif;color:#191919;margin:32px;max-width:1100px}",
           ".hdr{display:flex;align-items:center;gap:20px;background:#020d17;padding:14px 20px;border-radius:8px;color:#fff}",
           ".hdr img{height:70px}.hdr h1{font-size:20px;margin:0}.hdr p{margin:2px 0 0;color:#b8c4cf}",
           "h2{font-size:16px;margin-top:28px;border-bottom:1px solid #ddd}",
           "table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:4px 8px;",
           "border-bottom:1px solid #eee;vertical-align:top}th{color:#666;font-weight:600}",
           ".pass{color:#006c10}.warn{color:#8a5a00}.fail,.critical{color:#b02a2b}.muted{color:#666}",
           "td.num{font-variant-numeric:tabular-nums}.legal{margin-top:40px;padding-top:12px;border-top:1px solid #ddd;",
           "color:#666;font-size:11px;white-space:pre-wrap}</style></head><body>",
           "<div class='hdr'><img src='%s' alt='AST-IP Solutions'><div><h1>Network test report</h1>"
           "<p>Probe <b>%s</b> &middot; generated %s &middot; results %s</p></div></div>" % (
               _logo_data_uri(), e(socket.gethostname()), fmt_t(time.time()), e(span)),
           "<h2>Overview</h2><table><tr><th>Test</th><th>Runs</th><th>Pass</th><th>Warn</th><th>Fail</th></tr>"]
    for k, v in sorted(by_kind.items()):
        out.append("<tr><td>%s</td><td class=num>%d</td><td class='num pass'>%d</td>"
                   "<td class='num warn'>%d</td><td class='num fail'>%d</td></tr>" % (
                       e(k), v["n"], v.get("pass", 0), v.get("warn", 0), v.get("fail", 0)))
    out.append("</table><h2>Key statistics</h2><table>")
    out.append("<tr><td>Throughput (Mbit/s)</td><td>%s</td></tr>" % stat(mbps))
    out.append("<tr><td>ICMP latency (ms)</td><td>%s</td></tr>" % stat(lat, 3))
    out.append("<tr><td>HTTP response time (ms)</td><td>%s</td></tr>" % stat(http_ms, 1))
    out.append("<tr><td>Estimated voice MOS</td><td>%s</td></tr></table>" % stat(mos_v))
    out.append("<h2>Active alerts (%d)</h2><table><tr><th>Severity</th><th>Since</th><th>Count</th><th>Alert</th></tr>" % len(act))
    for a in act:
        out.append("<tr><td class='%s'>%s</td><td>%s</td><td class=num>%d</td><td>%s</td></tr>" % (
            e(a["severity"]), e(a["severity"].upper()), fmt_t(a["first_ts"]), a["count"], e(a["message"])))
    out.append("</table><h2>Monitors (%d)</h2><table><tr><th>Name</th><th>Test</th><th>Target</th>"
               "<th>Interval</th><th>Last status</th><th>Last run</th></tr>" % len(mons))
    for m in mons:
        out.append("<tr><td>%s</td><td>%s/%s</td><td>%s</td><td>%d min</td><td class='%s'>%s</td><td>%s</td></tr>" % (
            e(m["name"]), e(m["kind"] or ""), e(m["subtype"] or ""), e(m["target"] or ""), m["interval_s"] // 60,
            e(m["last_status"] or ""), e((m["last_status"] or "-").upper()), fmt_t(m["last_run"])))
    out.append("</table><h2>All results</h2><table><tr><th>Time</th><th>Test</th><th>Target</th>"
               "<th>Agent</th><th>Status</th><th>Summary</th></tr>")
    for r in rows:
        summ = ", ".join("%s=%s" % (k, v) for k, v in _flat(r["summary"]).items() if v not in (None, ""))
        out.append("<tr><td>%s</td><td>%s/%s</td><td>%s</td><td>%s</td><td class='%s'>%s</td><td>%s</td></tr>" % (
            fmt_t(r["ts"]), e(r["kind"]), e(r["subtype"] or ""), e(r["target"] or ""), e(r["agent"] or "local"),
            e(r["status"]), e(r["status"].upper()), e(summ[:600])))
    out.append("</table><div class='legal'><b>%s</b> &middot; %s v%s\n\n%s</div></body></html>" % (
        e(COPYRIGHT), e(PRODUCT), __version__, e(DISCLAIMER)))
    resp = Response("".join(out), mimetype="text/html")
    if request.args.get("download"):
        resp.headers["Content-Disposition"] = "attachment; filename=netprobe-report.html"
    return resp


# ------------------------------------------------------------------ main
def main():
    global db, jobs, alerts, TOOLBOX
    ap = argparse.ArgumentParser(description="%s - %s" % (PRODUCT, COPYRIGHT))
    ap.add_argument("--host", default=os.environ.get("NETPROBE_HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("NETPROBE_PORT", 8080)))
    ap.add_argument("--db", default=os.environ.get("NETPROBE_DB", os.path.join(BASE, "data", "netprobe.db")))
    ap.add_argument("--auth", default=os.environ.get("NETPROBE_AUTH"),
                    help="user:password for HTTP basic auth on the portal")
    ap.add_argument("--agent-token", default=os.environ.get("NETPROBE_AGENT_TOKEN"),
                    help="allow a central NetProbe portal to run tests on this probe with this bearer token")
    ap.add_argument("--cert", help="TLS certificate (PEM) to serve the portal over HTTPS")
    ap.add_argument("--key", help="TLS private key (PEM)")
    ap.add_argument("--listen", metavar="PORTS",
                    help="start the TCP+UDP test listener at startup: 5210, or a range such as 5210-5217")
    ap.add_argument("--server-only", action="store_true",
                    help="run only the test listener (no web portal), like 'iperf3 -s'")
    ap.add_argument("--mcp-token", default=os.environ.get("NETPROBE_MCP_TOKEN"),
                    help="bearer token for AI agents on /mcp (or generate one in Settings > AI)")
    ap.add_argument("--simulate", metavar="LIST",
                    help="answer as these services at startup: dns,ntp,radius,print,ad,http or all")
    ap.add_argument("--sim-domain", default="netprobe.test", help="domain the simulated DC/DNS serves")
    ap.add_argument("--sim-radius-secret", default=os.environ.get("NETPROBE_SIM_SECRET"),
                    help="RADIUS shared secret for the simulator (or set NETPROBE_SIM_SECRET)")
    ap.add_argument("--sim-radius-user", default=os.environ.get("NETPROBE_SIM_USER"),
                    help="user:password the simulated RADIUS accepts (default: any)")
    ap.add_argument("--sim-vlan", default="", help="VLAN the simulated RADIUS returns on accept")
    ap.add_argument("--sim-tcp", default="", help="extra TCP ports to accept, e.g. 22,3389,8000-8010")
    ap.add_argument("--sim-snmp-community", default=os.environ.get("NETPROBE_SIM_SNMP_COMMUNITY"),
                    help="SNMP community the simulated agent accepts (or set NETPROBE_SIM_SNMP_COMMUNITY)")
    ap.add_argument("--sim-opt", action="append", default=[], metavar="KEY=VALUE",
                    help="DHCP simulator settings, e.g. dhcp_pool=10.9.0.100-10.9.0.150, dhcp_router=10.9.0.1, "
                         "dhcp_option150=10.0.0.5, dhcp_option43=10.0.0.20 (WLC), dhcp_mode=local, "
                         "dhcp_interface=eth1")
    ap.add_argument("--update-repo", default=update.DEFAULT_REPO, metavar="OWNER/REPO",
                    help="GitHub repository to look for new versions in (default: %(default)s)")
    a = ap.parse_args()
    SIM["cert_dir"] = os.path.dirname(os.path.abspath(a.db))
    print("%s v%s\n%s Proprietary software - authorized use only." % (PRODUCT, __version__, COPYRIGHT))
    if a.simulate:
        names = list(simulate.SERVICES) if a.simulate.strip() == "all" else re.split(r"[\s,]+", a.simulate)
        ru, _, rp = (a.sim_radius_user or "").partition(":")
        for svc, have, how in (("radius", a.sim_radius_secret, "--sim-radius-secret or NETPROBE_SIM_SECRET"),
                               ("tacacs", a.sim_radius_secret, "--sim-radius-secret or NETPROBE_SIM_SECRET"),
                               ("snmp", a.sim_snmp_community,
                                "--sim-snmp-community or NETPROBE_SIM_SNMP_COMMUNITY")):
            if svc in names and not have:
                if a.simulate.strip() == "all":
                    names.remove(svc)
                    print("simulator: %s skipped (needs %s)" % (svc, how))
                else:
                    sys.exit("--simulate %s needs %s" % (svc, how))
        opts = {}
        for kv in a.sim_opt:
            k, sep, v = kv.partition("=")
            if not sep or not k.startswith("dhcp_"):
                sys.exit("--sim-opt takes dhcp_*=value settings, e.g. dhcp_pool=10.9.0.100-10.9.0.150")
            opts[k] = v
        try:
            cfg = simulate.parse_config({"services": names, "domain": a.sim_domain,
                                         "radius_secret": a.sim_radius_secret or "",
                                         "radius_user": ru, "radius_password": rp,
                                         "vlan": a.sim_vlan, "extra_tcp": a.sim_tcp,
                                         "snmp_community": a.sim_snmp_community or "", **opts})
        except ValueError as e:
            sys.exit("--simulate: %s" % e)
        sim = sim_start(cfg)
        for L in sim.listeners:
            if L["handler"] == "rtp" and L["port"] != simulate.RTP_PORTS[0]:
                continue
            print("simulator %-7s %s/%-11s %s" % (L["service"], L["proto"], L["port"] if L["handler"] != "rtp"
                                                  else "%d-%d" % (simulate.RTP_PORTS[0], simulate.RTP_PORTS[-1]),
                                                 "listening" if L["ok"] else "NOT AVAILABLE: " + L["error"]))
    if a.server_only:
        for port in perf.port_list(a.listen or "", perf.DEFAULT_PORT):
            perf.PerfServer(port).start()
            print("test listener on tcp/udp %d" % port)
        print("Ctrl+C to stop")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            return
    if a.agent_token and len(a.agent_token) < 16:
        sys.exit("--agent-token must be at least 16 characters")
    CFG["auth"], CFG["agent_token"] = a.auth, a.agent_token
    if a.mcp_token and len(a.mcp_token) < 24:
        sys.exit("--mcp-token must be at least 24 characters")
    CFG["mcp_token"] = a.mcp_token
    db = DB(a.db)
    alerts = AlertEngine(db)
    jobs = JobManager(db, on_done=on_result)
    TOOLBOX = ai.Toolbox({"db": db, "jobs": jobs, "launch": launch, "info": info_dict,
                          "simulator": lambda: SIM["sim"].status() if SIM["sim"] else {"running": False}})
    threading.Thread(target=scheduler_loop, daemon=True, name="scheduler").start()
    try:
        UPD["u"] = update.Updater(BASE, os.path.dirname(os.path.abspath(a.db)), repo=a.update_repo,
                                  busy=lambda: ["%s %s" % (j["kind"], j["target"] or "") for j in jobs.active()],
                                  restart=update.restart_process)
    except ValueError as e:
        sys.exit("--update-repo: %s" % e)
    threading.Thread(target=update_loop, daemon=True, name="update-check").start()
    if a.listen:
        for port in perf.port_list(a.listen):
            servers[port] = perf.PerfServer(port).start()
            print("test listener on tcp/udp %d" % port)
    if a.agent_token:
        print("agent mode: central portals may run tests here with the configured token")
    if os.geteuid() != 0:
        print("note: not running as root - ICMP/traceroute/MTU fall back or need CAP_NET_RAW", file=sys.stderr)
    ssl_ctx = (a.cert, a.key) if a.cert and a.key else None
    print("portal on %s://%s:%d" % ("https" if ssl_ctx else "http", a.host, a.port))
    app.run(host=a.host, port=a.port, threaded=True, ssl_context=ssl_ctx)


if __name__ == "__main__":
    main()
