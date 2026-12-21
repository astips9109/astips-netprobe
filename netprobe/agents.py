# Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved.
# Proprietary and confidential. Unauthorized copying, distribution or use is prohibited.
"""Distributed agents: a central portal runs any test *from* a remote NetProbe agent.

The agent is an ordinary NetProbe started with --agent-token <token>. The portal calls the
agent's own REST API with 'Authorization: Bearer <token>', follows the remote job and mirrors
its progress/log locally, then stores the result tagged with the agent's name.
"""
import json
import ssl
import time
import urllib.error
import urllib.request


def call(agent, method, path, body=None, timeout=15):
    url = agent["url"].rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Content-Type": "application/json", "Authorization": "Bearer %s" % (agent.get("token") or "")})
    ctx = ssl.create_default_context()
    if not agent.get("verify_tls", 1):
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read()).get("error")
        except ValueError:
            msg = None
        raise RuntimeError("agent %s: HTTP %d %s" % (agent["name"], e.code, msg or e.reason))
    except (urllib.error.URLError, OSError) as e:
        raise RuntimeError("agent %s unreachable: %s" % (agent["name"], getattr(e, "reason", e)))


def upload(agent, path, filename, fields=None, timeout=300):
    """POST a file to an agent as multipart/form-data (used to push a software update)."""
    import secrets
    b = "----netprobe" + secrets.token_hex(12)
    head = b"".join(("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n" % (b, k, v)).encode()
                    for k, v in (fields or {}).items())
    head += ("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n"
             "Content-Type: application/octet-stream\r\n\r\n" % (b, filename)).encode()
    with open(path, "rb") as f:
        data = head + f.read() + ("\r\n--%s--\r\n" % b).encode()
    url = agent["url"].rstrip("/") + "/api/update/upload"
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "multipart/form-data; boundary=" + b, "Authorization": "Bearer %s" % (agent.get("token") or "")})
    ctx = ssl.create_default_context()
    if not agent.get("verify_tls", 1):
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read()).get("error")
        except ValueError:
            msg = None
        raise RuntimeError("agent %s: HTTP %d %s" % (agent["name"], e.code, msg or e.reason))
    except (urllib.error.URLError, OSError) as e:
        raise RuntimeError("agent %s unreachable: %s" % (agent["name"], getattr(e, "reason", e)))


def remote_run(job, agent, endpoint, payload, max_seconds=3600):
    r = call(agent, "POST", "/api/" + endpoint, payload)
    rid = r["job"]
    job.log("dispatched to agent %s (%s) as job %s" % (agent["name"], agent["url"], rid))
    t0 = time.time()
    remote = {}
    while time.time() - t0 < max_seconds:
        if job.cancel.is_set():
            try:
                call(agent, "POST", "/api/jobs/%s/cancel" % rid, {})
            except RuntimeError:
                pass
        time.sleep(1.0)
        try:
            remote = call(agent, "GET", "/api/jobs/%s" % rid)
        except RuntimeError as e:
            job.log(str(e))
            continue
        job.progress = remote.get("progress") or {}
        job.log_lines[:] = ["[%s] %s" % (agent["name"], line) for line in remote.get("log", [])][-300:]
        if remote.get("status") != "running":
            break
    else:
        raise RuntimeError("agent job did not finish within %ds" % max_seconds)
    if remote.get("status") == "error":
        raise RuntimeError("agent %s: %s" % (agent["name"], remote.get("error")))
    data = remote.get("data") or {}
    data["agent_result_id"] = remote.get("result_id")
    return remote["status"], remote.get("summary") or {}, data
