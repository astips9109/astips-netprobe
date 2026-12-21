# Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved.
# Proprietary and confidential. Unauthorized copying, distribution or use is prohibited.
"""Alert rules engine.

Every saved result is evaluated against the enabled rules. Conditions:
  status_fail      result status is fail
  status_not_pass  result status is warn or fail
  metric           summary[metric] <op> threshold   (e.g. loss_pct > 1)
  path_change      traceroute hop sequence differs from the previous trace of the same
                   monitor / destination (route change detection)
An alert is keyed by rule + monitor/agent/target: it opens once, counts repeats while
the condition persists, and clears (with a "resolved" notification) when it stops.
"""
import json
import socket
import ssl
import threading
import time
import urllib.request

from . import COMPANY, PRODUCT

OPS = {">": lambda a, b: a > b, ">=": lambda a, b: a >= b, "<": lambda a, b: a < b,
       "<=": lambda a, b: a <= b, "==": lambda a, b: a == b, "!=": lambda a, b: a != b}
SYSLOG_SEV = {"critical": 2, "warning": 4, "info": 6}


def dig(d, path):
    for part in str(path).split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(part)
    return d


def path_signature(result):
    return [h.get("ip") or "*" for h in (result.get("data") or {}).get("hops", [])]


class Notifier:
    def __init__(self, db):
        self.db = db

    def send(self, alert, event, rule_webhook=None):
        msg = "%s %s [%s] %s" % ("\U0001F534" if event == "triggered" and alert["severity"] == "critical"
                                  else "\U0001F7E0" if event == "triggered" else "\u2705",
                                  "ALERT" if event == "triggered" else "RESOLVED",
                                  alert["severity"].upper(), alert["message"])
        payload = {"text": msg, "source": PRODUCT, "company": COMPANY, "event": event,
                   "alert": {k: alert.get(k) for k in ("id", "severity", "message", "target", "kind",
                                                       "subtype", "agent", "monitor_id", "value",
                                                       "first_ts", "last_ts", "count")}}
        url = rule_webhook or self.db.setting("webhook_url")
        if url:
            threading.Thread(target=self._webhook, args=(url, payload), daemon=True).start()
        host = self.db.setting("syslog_host")
        if host:
            self._syslog(host, int(self.db.setting("syslog_port", 514) or 514),
                         SYSLOG_SEV.get(alert["severity"], 5) if event == "triggered" else 6, msg)

    @staticmethod
    def _webhook(url, payload):
        try:
            req = urllib.request.Request(url, data=json.dumps(payload, default=str).encode(),
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10, context=ssl.create_default_context()).read()
        except Exception:  # noqa - best effort
            pass

    @staticmethod
    def _syslog(host, port, sev, msg):
        pri = 16 * 8 + sev  # facility local0
        line = "<%d>%s %s netprobe: %s" % (pri, time.strftime("%b %d %H:%M:%S"),
                                           socket.gethostname(), msg)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(line.encode("utf-8", "replace")[:1024], (host, port))
        except OSError:
            pass

    def test(self):
        self.send({"severity": "info", "message": "Test notification from %s" % socket.gethostname(),
                   "target": None, "kind": "test"}, "triggered")


class AlertEngine:
    def __init__(self, db):
        self.db = db
        self.notifier = Notifier(db)
        self.lock = threading.Lock()

    def _matches(self, rule, r):
        if rule["kind"] and rule["kind"] != r["kind"]:
            return False
        if rule["subtype"] and rule["subtype"] != r["subtype"]:
            return False
        if rule["monitor_id"] and rule["monitor_id"] != r.get("monitor_id"):
            return False
        return True

    def _check(self, rule, r):
        """-> (violated: bool|None, value, detail). None = not applicable."""
        c = rule["condition"]
        if c == "status_fail":
            return r["status"] == "fail", r["status"], r["summary"].get("error") or ""
        if c == "status_not_pass":
            return r["status"] != "pass", r["status"], r["summary"].get("error") or ""
        if c == "metric":
            v = dig(r["summary"], rule["metric"])
            if not isinstance(v, (int, float)) or isinstance(v, bool):
                return None, None, ""
            op = OPS.get(rule["op"] or ">")
            return op(v, float(rule["threshold"] or 0)), v, "%s = %s (threshold %s %s)" % (
                rule["metric"], v, rule["op"], rule["threshold"])
        if c == "path_change":
            if r["kind"] != "trace":
                return None, None, ""
            # only compare complete paths: a trace that never reached the destination is a
            # reachability problem (caught by other rules), not a route change
            if not r["summary"].get("reached"):
                return None, None, ""
            prev = [p for p in self.db.list(kind="trace", monitor_id=r.get("monitor_id"),
                                             target=None if r.get("monitor_id") else r["target"],
                                             agent=r.get("agent") or "", before_id=r["id"], limit=20,
                                             full=True)
                    if p["summary"].get("reached")]
            if not prev:
                return None, None, ""
            a, b = path_signature(prev[0]), path_signature(r)
            if not a or not b:
                return None, None, ""
            # compare responding routers only; silent hops (*) are not evidence of a change
            if len(a) == len(b) and all(x == y or "*" in (x, y) for x, y in zip(a, b)):
                return False, None, ""
            ra, rb = [x for x in a if x != "*"], [x for x in b if x != "*"]
            if ra == rb:
                return False, None, ""
            added = [x for x in rb if x not in ra]
            removed = [x for x in ra if x not in rb]
            detail = "path changed (%d -> %d hops)" % (len(a), len(b))
            if added:
                detail += "; new: %s" % ", ".join(added)
            if removed:
                detail += "; no longer used: %s" % ", ".join(removed)
            if not added and not removed:
                detail += "; same routers in a different order"
            return True, json.dumps({"before": a, "after": b}), detail
        return None, None, ""

    def evaluate(self, r):
        if not r:
            return
        rules = self.db.q("SELECT * FROM rules WHERE enabled=1")
        for rule in rules:
            if not self._matches(rule, r):
                continue
            violated, value, detail = self._check(rule, r)
            if violated is None:
                continue
            key = "%s|%s|%s|%s" % (rule["id"], r.get("monitor_id") or "", r.get("agent") or "",
                                   r["target"] if not r.get("monitor_id") else "")
            with self.lock:
                cur = self.db.q("SELECT * FROM alerts WHERE key=? AND state='active'", (key,))
                now = time.time()
                where = " from agent %s" % r["agent"] if r.get("agent") else ""
                msg = "%s: %s/%s -> %s%s. %s" % (rule["name"], r["kind"], r["subtype"], r["target"],
                                                 where, detail)
                if violated and cur:
                    self.db.x("UPDATE alerts SET last_ts=?, count=count+1, value=?, result_id=?, message=?"
                              " WHERE id=?", (now, str(value), r["id"], msg, cur[0]["id"]))
                elif violated:
                    aid = self.db.x(
                        "INSERT INTO alerts(rule_id,key,monitor_id,agent,kind,subtype,target,state,severity,"
                        "message,value,first_ts,last_ts,result_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (rule["id"], key, r.get("monitor_id"), r.get("agent"), r["kind"], r["subtype"],
                         r["target"], "active", rule["severity"], msg, str(value), now, now, r["id"]))
                    self.notifier.send(self.db.q("SELECT * FROM alerts WHERE id=?", (aid,))[0],
                                       "triggered", rule["webhook"])
                elif cur:
                    self.db.x("UPDATE alerts SET state='cleared', cleared_ts=? WHERE id=?",
                              (now, cur[0]["id"]))
                    a = dict(cur[0], message="%s (resolved after %d occurrence(s))" % (
                        cur[0]["message"], cur[0]["count"]))
                    self.notifier.send(a, "cleared", rule["webhook"])
