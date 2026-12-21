# Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved.
# Proprietary and confidential. Unauthorized copying, distribution or use is prohibited.
"""AI integration.

Two front doors onto one toolbox of NetProbe operations:

* MCP server (/mcp): AI agents and assistants that speak the Model Context Protocol (Claude Desktop,
  Claude Code, other MCP clients) connect with a bearer token and can read results, alerts and
  monitors and - only when an administrator allows it - run tests from this probe or its agents.
* Built-in assistant: "Ask AI" explains a result or a PCAP analysis, and a chat assistant can
  investigate with the same tools. It calls Claude through the Anthropic Python SDK with the
  operator's own API key. It is off until an administrator enables it, and only what is sent
  in a request (results, host names, addresses) leaves the probe.

Guard rails, whatever the caller: secrets are never returned; flood-mode bandwidth tests are
refused (a person must start those from the portal); test durations are capped; every tool call
is logged.
"""
import hashlib
import hmac
import json
import threading
import time
import uuid

DEFAULT_MODEL = "claude-opus-5-5"
TEST_ENDPOINTS = ["perf", "qos", "trace", "capture", "service/dns", "service/ntp", "service/icmp",
                  "service/radius", "service/print", "service/ad", "service/http", "service/mtu",
                  "service/ports", "service/dhcp", "service/syslog", "service/snmp", "service/tacacs",
                  "service/sip"]
MAX_TOOL_TEXT = 30000
SECRET_WORDS = ("secret", "password", "passwd", "token", "api_key", "apikey", "community", "private_key")


def _is_secret(k):
    k = str(k).lower()
    return k == "key" or (not k.endswith("_set") and any(w in k for w in SECRET_WORDS))
SYSTEM_PROMPT = """You are the network analysis assistant built into AST-IP NetProbe, a network \
testing portal used by network administrators. NetProbe runs throughput/bandwidth tests (TCP/UDP, \
DSCP marking), QoS/DSCP preservation tests with voice MOS, MTR-style traceroutes, service tests \
(DNS, NTP, ICMP, RADIUS/Cisco ISE, printing, Active Directory/domain controllers, HTTP(S), path MTU, \
TCP ports), PCAP analysis, scheduled monitors with alerts, and remote agents at other sites.

How to work:
- Base every statement on the data you were given or fetched with the tools. Quote the numbers \
that matter (loss %, latency, retransmissions, DSCP values, hop addresses, error codes).
- Separate what the data shows from what you infer. Say how confident you are when you infer.
- Give concrete next steps: which NetProbe test to run next and against what, and device-side \
checks (e.g. interface error counters, QoS policy, ACLs, MTU/MSS, ISE live logs) where relevant.
- Keep answers short and structured: a one-line verdict, then findings, then next steps.
- Only run tests when they are needed to answer the question, keep them short, and never point \
load tests at hosts the user did not mention."""


def _trim(obj, depth=0):
    """Make a result small enough for a prompt: cut long lists and deep nesting."""
    if isinstance(obj, dict):
        return {k: ("******" if _is_secret(k) and v else _trim(v, depth + 1))
                for k, v in obj.items()}
    if isinstance(obj, list):
        out = [_trim(x, depth + 1) for x in obj[:40]]
        if len(obj) > 40:
            out.append("... %d more items" % (len(obj) - 40))
        return out
    if isinstance(obj, str) and len(obj) > 2000:
        return obj[:2000] + "..."
    return obj


def _dump(obj, limit=MAX_TOOL_TEXT):
    s = json.dumps(_trim(obj), default=str, separators=(",", ":"))
    return s if len(s) <= limit else s[:limit] + '..."(truncated)"'


def _compact(r):
    return {k: r.get(k) for k in ("id", "ts", "kind", "subtype", "target", "agent", "status",
                                  "summary", "monitor_id") if k in r}


class Toolbox:
    """The NetProbe operations an AI may use. ctx: db, jobs, launch(endpoint, payload, agent_id),
    info() -> dict, simulator() -> dict."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.log = []

    # ------------------------------------------------------------- definitions
    def specs(self):
        allow = self.allow_tests()
        tools = [
            ("get_probe_info", "Describe this NetProbe probe: host name, version, root rights, "
             "running listeners, the service simulator, configured remote agents and active alert count.",
             {"type": "object", "properties": {}, "additionalProperties": False}),
            ("list_results", "List recent stored test results, newest first, with their summary metrics. "
             "Use it to find result ids, then get_result for details.",
             {"type": "object", "properties": {
                 "kind": {"type": "string", "enum": ["perf", "qos", "trace", "service", "pcap"],
                          "description": "Only this test type."},
                 "subtype": {"type": "string", "description": "e.g. dns, radius, ad, http, icmp (service tests)."},
                 "status": {"type": "string", "enum": ["pass", "warn", "fail"]},
                 "limit": {"type": "integer", "minimum": 1, "maximum": 50}},
              "additionalProperties": False}),
            ("get_result", "Get one stored result with its full data (hops, streams, rows, PCAP findings...).",
             {"type": "object", "properties": {"id": {"type": "integer"}}, "required": ["id"],
              "additionalProperties": False}),
            ("list_alerts", "List alerts raised by monitors.",
             {"type": "object", "properties": {"state": {"type": "string", "enum": ["active", "all"]}},
              "additionalProperties": False}),
            ("list_monitors", "List scheduled monitors with their last status.",
             {"type": "object", "properties": {}, "additionalProperties": False}),
            ("list_agents", "List remote NetProbe agents (other sites) that tests can run from.",
             {"type": "object", "properties": {}, "additionalProperties": False}),
        ]
        if allow:
            tools.append(("run_test", (
                "Run a NetProbe test now and wait for its result (up to 5 minutes). "
                "test=perf: params host, protocol tcp|udp, direction upload|download|bidir, duration (s, max 30), "
                "streams, ports, bandwidth_mbps, dscp, engine native|iperf3 (needs a NetProbe/iperf3 server at host). "
                "test=qos: host, port. test=trace: host, mode icmp|udp|tcp, port, rounds. "
                "test=capture: interface, seconds (max 60), bpf. "
                "service/dns: server, names, qtype. service/ntp: servers. service/icmp: hosts, count, dscp. "
                "service/radius: servers, secret, username, password, mode pap|mab|status. "
                "service/print: hosts. service/ad: domain, dcs, dns_server. service/http: urls. "
                "service/mtu: hosts. service/ports: hosts, ports. "
                "service/dhcp: servers, mode relay|broadcast, interface, full, expect_options. "
                "service/syslog: servers, transport udp|tcp|tls, facility, severity, message. "
                "service/snmp: hosts, mode get|walk|v3discovery|trap|inform, version 1|2c, community, oids. "
                "service/tacacs: servers, secret, username, password, mode ascii|pap, author. "
                "service/sip: server, transport udp|tcp|tls, mode options|register|call, duration, "
                "dscp_signal, dscp_media. "
                "Optionally run it from a remote agent with agent_id (see list_agents)."),
                {"type": "object", "properties": {
                    "test": {"type": "string", "enum": TEST_ENDPOINTS},
                    "params": {"type": "object", "description": "Test parameters as listed above."},
                    "agent_id": {"type": "integer", "description": "Run from this remote agent instead of this probe."}},
                 "required": ["test", "params"], "additionalProperties": False}))
        return [{"name": n, "description": d, "input_schema": s} for n, d, s in tools]

    def allow_tests(self):
        return bool(self.ctx["db"].setting("ai_allow_tests", False))

    # ------------------------------------------------------------- execution
    def call(self, name, args, actor="ai"):
        """-> (text, is_error)."""
        args = args or {}
        t0 = time.time()
        try:
            fn = getattr(self, "t_" + name, None)
            if fn is None or name.startswith("_"):
                raise ValueError("unknown tool %s" % name)
            out = fn(**args)
            text, err = _dump(out), False
        except (ValueError, TypeError, KeyError, RuntimeError, PermissionError) as e:
            text, err = "Error: %s" % e, True
        self.log.append({"ts": t0, "actor": actor, "tool": name,
                         "args": _trim({k: v for k, v in args.items()}), "ok": not err,
                         "ms": round((time.time() - t0) * 1000)})
        del self.log[:-200]
        return text, err

    def t_get_probe_info(self):
        i = self.ctx["info"]()
        sim = self.ctx["simulator"]()
        return {k: i.get(k) for k in ("product", "version", "hostname", "root", "servers", "active_jobs",
                                      "active_alerts", "tools")} | {
            "simulator": {k: sim.get(k) for k in ("running", "services", "domain")},
            "agents": self.t_list_agents(), "ai_may_run_tests": self.allow_tests()}

    def t_list_results(self, kind=None, subtype=None, status=None, limit=20):
        rows = self.ctx["db"].list(kind, None, None, 200, False, subtype=subtype)
        if status:
            rows = [r for r in rows if r["status"] == status]
        return [_compact(r) for r in rows[:max(1, min(int(limit), 50))]]

    def t_get_result(self, id):
        r = self.ctx["db"].get(int(id))
        if not r:
            raise ValueError("no result %s" % id)
        return r

    def t_list_alerts(self, state="active"):
        where = "WHERE state='active'" if state != "all" else ""
        return self.ctx["db"].q("SELECT id,severity,state,message,count,first_ts,last_ts FROM alerts %s "
                                "ORDER BY last_ts DESC LIMIT 50" % where)

    def t_list_monitors(self):
        return self.ctx["db"].q("SELECT id,name,kind,subtype,target,interval_s,enabled,last_status,last_run "
                                "FROM monitors ORDER BY name")

    def t_list_agents(self):
        return self.ctx["db"].q("SELECT id,name,url,last_seen FROM agents ORDER BY name")

    def t_run_test(self, test, params, agent_id=None):
        if not self.allow_tests():
            raise PermissionError("running tests is disabled for AI (Settings > AI)")
        if test not in TEST_ENDPOINTS:
            raise ValueError("unknown test %s" % test)
        p = dict(params or {})
        if test == "perf":
            if p.get("rate_mode") == "flood" or (p.get("protocol") == "udp" and float(p.get("bandwidth_mbps", 10) or 0) <= 0):
                raise PermissionError("flood-mode bandwidth tests can only be started by a person in the portal")
            p["duration"] = min(int(p.get("duration", 10)), 30)
            p["streams"] = min(int(p.get("streams", 1)), 16)
        if test == "capture":
            p["seconds"] = min(int(p.get("seconds", 20)), 60)
        if test == "trace":
            p["rounds"] = min(int(p.get("rounds", 3) or 3), 10)
        job = self.ctx["launch"](test, p, agent_id)
        deadline = time.time() + 300
        while job.status == "running" and time.time() < deadline:
            time.sleep(0.5)
        if job.status == "running":
            job.cancel.set()
            raise RuntimeError("test did not finish within 5 minutes and was stopped")
        if job.error:
            raise RuntimeError(job.error)
        r = self.ctx["db"].get(job.result_id) if job.result_id else None
        return r or {"status": job.status}


# ----------------------------------------------------------------- MCP (Streamable HTTP, JSON)
MCP_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def mcp_auth_ok(header, stored_hash, cli_token=None):
    if not header.startswith("Bearer "):
        return False
    tok = header[7:].strip()
    if cli_token and hmac.compare_digest(tok, cli_token):
        return True
    return bool(stored_hash) and hmac.compare_digest(token_hash(tok), stored_hash)


def mcp_handle(msg, toolbox, server_name, version):
    """One JSON-RPC message -> response dict, or None for notifications."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
        return {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None,
                "error": {"code": -32600, "message": "invalid request"}}
    mid, method, params = msg.get("id"), msg["method"], msg.get("params") or {}
    if mid is None:  # notification (e.g. notifications/initialized)
        return None

    def ok(result):
        return {"jsonrpc": "2.0", "id": mid, "result": result}
    if method == "initialize":
        want = params.get("protocolVersion")
        return ok({"protocolVersion": want if want in MCP_VERSIONS else MCP_VERSIONS[1],
                   "capabilities": {"tools": {"listChanged": False}},
                   "serverInfo": {"name": server_name, "version": version},
                   "instructions": "AST-IP NetProbe network testing probe. Use list_results/get_result to "
                                   "read test history; run_test (when enabled) runs a test now."})
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": [{"name": t["name"], "description": t["description"],
                              "inputSchema": t["input_schema"]} for t in toolbox.specs()]})
    if method == "tools/call":
        name = params.get("name", "")
        if name not in {t["name"] for t in toolbox.specs()}:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "unknown tool: %s" % name}}
        text, err = toolbox.call(name, params.get("arguments") or {}, actor="mcp")
        return ok({"content": [{"type": "text", "text": text}], "isError": err})
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found: %s" % method}}


# ----------------------------------------------------------------- built-in assistant (Claude API)
def _client(api_key):
    try:
        import anthropic
    except ImportError:
        raise RuntimeError("the Anthropic Python SDK is not installed on this probe "
                           "(pip install anthropic, or re-run install.sh --with-ai)")
    return anthropic, anthropic.Anthropic(api_key=api_key or None, timeout=300.0)


def _create(client, model, system, messages, tools=None):
    kw = dict(model=model, max_tokens=16000, system=system, messages=messages,
              thinking={"type": "adaptive"}, output_config={"effort": "medium"},
              cache_control={"type": "ephemeral"},
              betas=["server-side-fallback-2026-07-01"], fallbacks="default")
    if tools:
        kw["tools"] = tools
    try:
        return client.beta.messages.create(**kw)
    except TypeError as e:
        if "authentication" in str(e).lower():
            raise RuntimeError("no Claude API key is configured: add one in AI & integrations, "
                               "or set ANTHROPIC_API_KEY for the NetProbe service") from None
        raise


def _text(resp):
    return "\n".join(b.text for b in resp.content if b.type == "text").strip()


def _api_error(anthropic, e):
    if isinstance(e, anthropic.AuthenticationError):
        return "the Claude API key was rejected - check it in Settings > AI"
    if isinstance(e, anthropic.PermissionDeniedError):
        return "this API key may not use model %s" % getattr(e, "model", "")
    if isinstance(e, anthropic.RateLimitError):
        return "rate limited by the Claude API - try again shortly"
    if isinstance(e, anthropic.APIStatusError):
        return "Claude API error %s: %s" % (e.status_code, getattr(e, "message", e))
    if isinstance(e, anthropic.APIConnectionError):
        return "cannot reach the Claude API (api.anthropic.com) from this probe"
    return str(e)


def analyze_result(api_key, model, result, question=""):
    anthropic, client = _client(api_key)
    kind = "%s/%s" % (result.get("kind"), result.get("subtype"))
    ask = question.strip() or ("Explain this %s result for a network administrator: is anything wrong, "
                               "what are the likely causes, and what should be checked or tested next?" % kind)
    content = "Test result from NetProbe (JSON):\n%s\n\n%s" % (_dump(result, 120000), ask)
    try:
        resp = _create(client, model, SYSTEM_PROMPT, [{"role": "user", "content": content}])
    except anthropic.APIError as e:
        raise RuntimeError(_api_error(anthropic, e))
    if resp.stop_reason == "refusal":
        return {"reply": "The AI declined to analyse this result.", "model": resp.model}
    reply = _text(resp)
    if resp.stop_reason == "max_tokens":
        reply += "\n\n(answer cut short)"
    return {"reply": reply, "model": resp.model,
            "usage": {"input": resp.usage.input_tokens, "output": resp.usage.output_tokens}}


CHATS = {}


def start_chat(api_key, model, history, toolbox, max_steps=10):
    """Run the assistant in the background; poll CHATS[id] for steps and the reply."""
    cid = uuid.uuid4().hex[:12]
    st = CHATS[cid] = {"id": cid, "status": "running", "steps": [], "reply": None, "error": None,
                       "started": time.time()}
    for k in [k for k, v in CHATS.items() if time.time() - v["started"] > 3600]:
        CHATS.pop(k, None)

    def run():
        try:
            anthropic, client = _client(api_key)
        except RuntimeError as e:
            st.update(status="error", error=str(e))
            return
        messages = [{"role": m["role"], "content": str(m["content"])[:20000]}
                    for m in history if m.get("role") in ("user", "assistant") and m.get("content")]
        tools = toolbox.specs()
        system = SYSTEM_PROMPT + ("\n\nYou may run tests with run_test." if toolbox.allow_tests() else
                                  "\n\nRunning tests is disabled; work from stored results and say which "
                                  "test the user should run.")
        try:
            for _ in range(max_steps):
                resp = _create(client, model, system, messages, tools)
                if resp.stop_reason == "refusal":
                    st.update(status="done", reply="The AI declined this request.")
                    return
                messages.append({"role": "assistant", "content": resp.content})
                uses = [b for b in resp.content if b.type == "tool_use"]
                if resp.stop_reason != "tool_use" or not uses:
                    reply = _text(resp)
                    if resp.stop_reason == "max_tokens":
                        reply += "\n\n(answer cut short)"
                    st.update(status="done", reply=reply, model=resp.model)
                    return
                results = []
                for b in uses:
                    step = {"tool": b.name, "input": _trim(b.input), "status": "running"}
                    st["steps"].append(step)
                    text, err = toolbox.call(b.name, b.input, actor="assistant")
                    step.update(status="error" if err else "done", output=text[:600])
                    results.append({"type": "tool_result", "tool_use_id": b.id, "content": text,
                                    "is_error": err})
                messages.append({"role": "user", "content": results})
            st.update(status="done", reply="I stopped after %d steps. Ask me to continue if needed." % max_steps)
        except anthropic.APIError as e:
            st.update(status="error", error=_api_error(anthropic, e))
        except RuntimeError as e:
            st.update(status="error", error=str(e))
        except Exception as e:  # noqa: BLE001 - surface any failure to the UI instead of a dead thread
            st.update(status="error", error="%s: %s" % (type(e).__name__, e))

    threading.Thread(target=run, daemon=True, name="ai-chat-" + cid).start()
    return st
