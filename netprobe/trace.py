# Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved.
# Proprietary and confidential. Unauthorized copying, distribution or use is prohibited.
"""Traceroute / MTR-style path analysis.

native  : raw ICMP socket (root / CAP_NET_RAW). Sends ICMP echo or UDP probes for every
          TTL in parallel (paced), repeats for N rounds and aggregates per hop
          loss / best / avg / worst / stdev, like mtr.
system  : shells out to traceroute(8) - used for TCP SYN mode, or when not root.
"""
import ipaddress
import os
import random
import re
import select
import shutil
import socket
import statistics
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, wait

from .services import _cksum


def classify(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if a.is_loopback:
        return "loopback"
    if a in ipaddress.ip_network("100.64.0.0/10"):
        return "cgnat"
    if a.is_private:
        return "private"
    return "public"


def reverse_dns(ips, timeout=3.0):
    out = {}
    ips = [i for i in set(ips) if i]
    if not ips:
        return out
    ex = ThreadPoolExecutor(max_workers=16)

    def look(ip):
        try:
            out[ip] = socket.gethostbyaddr(ip)[0]
        except OSError:
            pass
    wait([ex.submit(look, ip) for ip in ips], timeout=timeout)
    ex.shutdown(wait=False)
    return out


def _aggregate(per_ttl, max_ttl):
    hops = []
    for ttl in range(1, max_ttl + 1):
        probes = per_ttl.get(ttl, [])
        if not probes:
            continue
        ips = [p["ip"] for p in probes if p["ip"]]
        rtts = [p["rtt"] for p in probes if p["rtt"] is not None]
        ip = max(set(ips), key=ips.count) if ips else None
        hops.append({
            "ttl": ttl, "ip": ip, "ips": sorted(set(ips)), "sent": len(probes),
            "recv": len(rtts), "loss_pct": round(100.0 * (len(probes) - len(rtts)) / len(probes), 1),
            "best": round(min(rtts), 3) if rtts else None,
            "avg": round(sum(rtts) / len(rtts), 3) if rtts else None,
            "worst": round(max(rtts), 3) if rtts else None,
            "stdev": round(statistics.pstdev(rtts), 3) if len(rtts) > 1 else 0.0,
            "last": round(rtts[-1], 3) if rtts else None,
            "kind": classify(ip) if ip else "no-reply"})
    # MTR rule: loss that does not carry on to later hops is the router rate-limiting
    # ICMP replies to itself, not forwarding loss. effective_loss = min over this+later hops.
    eff = None
    for h in reversed(hops):
        if h["ip"]:
            eff = h["loss_pct"] if eff is None else min(eff, h["loss_pct"])
            h["effective_loss_pct"] = eff
            if h["loss_pct"] > eff:
                h["loss_note"] = "loss not carried to later hops - likely ICMP rate limiting"
        else:
            h["effective_loss_pct"] = None
    return hops


def native_trace(job, dest_ip, max_hops=30, probes=3, rounds=1, timeout=2.0, mode="icmp",
                 port=33434, dscp=0, size=60):
    rx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    if mode == "icmp":
        tx = rx
    else:
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if dscp:
        tx.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, int(dscp) << 2)
    ident = random.randint(1, 0xFFFF)
    per_ttl, reached_ttl = {}, None
    payload = os.urandom(max(0, int(size) - 28))
    base_port = int(port)
    try:
        for rnd in range(int(rounds)):
            if job.cancel.is_set():
                break
            pending = {}  # key -> (ttl, t_sent)
            limit = reached_ttl or int(max_hops)
            # round-robin across TTLs so one router never gets a burst (ICMP rate limiting)
            sched = [(ttl, q) for q in range(int(probes)) for ttl in range(1, limit + 1)]
            gap = 0.008
            next_send = time.time()
            last_send = None
            while True:
                now = time.time()
                if sched and now >= next_send:
                    ttl, q = sched.pop(0)
                    tx.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                    seq = (rnd * 16 + q) % 256 | (ttl << 8)
                    if mode == "icmp":
                        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
                        pkt = struct.pack("!BBHHH", 8, 0, _cksum(hdr + payload), ident, seq) + payload
                        tx.sendto(pkt, (dest_ip, 0))
                        key = seq
                    else:
                        dport = base_port + ((ttl * 16 + q + rnd * 997) % 2000)
                        tx.sendto(payload, (dest_ip, dport))
                        key = dport
                    pending[key] = (ttl, time.time())
                    per_ttl.setdefault(ttl, []).append({"ip": None, "rtt": None, "_k": (rnd, key)})
                    last_send = time.time()
                    next_send = last_send + gap
                    continue
                if not sched and last_send and now - last_send > float(timeout):
                    break
                if not pending and not sched:
                    break
                wait_s = (next_send - now) if sched else (float(timeout) - (now - last_send))
                r, _, _ = select.select([rx], [], [], max(0.0, min(wait_s, 0.2)))
                if not r:
                    continue
                data, addr = rx.recvfrom(65535)
                t_rx = time.time()
                ihl = (data[0] & 0x0F) * 4
                icmp = data[ihl:]
                if len(icmp) < 8:
                    continue
                typ, code = icmp[0], icmp[1]
                key, final = None, False
                if typ == 0 and mode == "icmp":
                    rid, rseq = struct.unpack_from("!HH", icmp, 4)
                    if rid == ident:
                        key, final = rseq, True
                elif typ in (11, 3) and len(icmp) >= 36:
                    inner = icmp[8:]
                    iihl = (inner[0] & 0x0F) * 4
                    proto = inner[9]
                    if socket.inet_ntoa(inner[16:20]) != dest_ip or len(inner) < iihl + 8:
                        continue
                    if mode == "icmp" and proto == 1:
                        rid, rseq = struct.unpack_from("!HH", inner, iihl + 4)
                        if rid == ident:
                            key = rseq
                    elif mode != "icmp" and proto == 17:
                        key = struct.unpack_from("!H", inner, iihl + 2)[0]
                    final = typ == 3
                if key is None or key not in pending:
                    continue
                ttl, t_sent = pending.pop(key)
                for p in per_ttl[ttl]:
                    if p["_k"] == (rnd, key):
                        p.update(ip=addr[0], rtt=(t_rx - t_sent) * 1000, code=(typ, code))
                if final and addr[0] == dest_ip:
                    reached_ttl = min(reached_ttl or ttl, ttl)
            # live progress
            hops = _aggregate({k: v for k, v in per_ttl.items() if not reached_ttl or k <= reached_ttl},
                              reached_ttl or int(max_hops))
            job.progress = {"hops": hops, "round": rnd + 1, "rounds": int(rounds),
                            "pct": (rnd + 1) / int(rounds) * 100}
            job.log("round %d/%d: %d hops%s" % (rnd + 1, rounds, len(hops),
                                                 " (destination reached)" if reached_ttl else ""))
    finally:
        rx.close()
        if tx is not rx:
            tx.close()
    limit = reached_ttl or int(max_hops)
    per_ttl = {k: v for k, v in per_ttl.items() if k <= limit}
    # trim trailing all-silent hops when destination never answered
    if not reached_ttl:
        while per_ttl and all(p["ip"] is None for p in per_ttl[max(per_ttl)]):
            last_silent = max(per_ttl)
            if last_silent <= 1:
                break
            del per_ttl[last_silent]
    return _aggregate(per_ttl, limit), bool(reached_ttl)


def system_trace(job, host, max_hops=30, probes=3, timeout=2.0, mode="udp", port=33434, dscp=0):
    exe = shutil.which("traceroute")
    if exe:
        cmd = [exe, "-n", "-q", str(int(probes)), "-w", str(float(timeout)), "-m", str(int(max_hops))]
        if mode == "icmp":
            cmd.append("-I")
        elif mode == "tcp":
            cmd += ["-T", "-p", str(int(port))]
        else:
            cmd += ["-U", "-p", str(int(port))] if os.geteuid() == 0 else []
        if dscp:
            cmd += ["-t", str(int(dscp) << 2)]
        cmd.append(host)
    elif shutil.which("tracepath"):
        cmd = [shutil.which("tracepath"), "-n", "-m", str(int(max_hops)), host]
    else:
        raise RuntimeError("no traceroute/tracepath binary and not root - install traceroute "
                           "or run NetProbe as root")
    job.log(" ".join(cmd))
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    per_ttl, dest_ip = {}, None
    for line in p.stdout:
        if job.cancel.is_set():
            p.kill()
            break
        m = re.match(r"traceroute to \S+ \(([\d.]+)\)", line)
        if m:
            dest_ip = m.group(1)
            continue
        m = re.match(r"\s*(\d+)[:?]?\s+(.*)", line)
        if not m:
            continue
        ttl, rest = int(m.group(1)), m.group(2)
        probes_l, cur_ip = [], None
        for tok in re.finditer(r"(\d+\.\d+\.\d+\.\d+)|([\d.]+)\s*ms|(\*)|(no reply)", rest):
            if tok.group(1):
                cur_ip = tok.group(1)
            elif tok.group(2):
                probes_l.append({"ip": cur_ip, "rtt": float(tok.group(2))})
            elif tok.group(3) or tok.group(4):
                probes_l.append({"ip": None, "rtt": None})
        if probes_l:
            per_ttl.setdefault(ttl, []).extend(probes_l)
            job.progress = {"hops": _aggregate(per_ttl, ttl)}
    p.wait()
    mx = max(per_ttl) if per_ttl else 0
    hops = _aggregate(per_ttl, mx)
    reached = bool(hops and dest_ip and hops[-1]["ip"] == dest_ip)
    return hops, reached


def run_trace(job, host, mode="icmp", engine="auto", max_hops=30, probes=3, rounds=1,
              timeout=2.0, port=33434, dscp=0, **_):
    dest_ip = socket.gethostbyname(host.strip())
    max_hops, probes = max(1, min(int(max_hops), 64)), max(1, min(int(probes), 10))
    rounds = max(1, min(int(rounds), 100))
    if mode not in ("icmp", "udp", "tcp"):
        mode = "icmp"
    use_native = engine == "native" or (engine == "auto" and os.geteuid() == 0 and mode != "tcp")
    job.log("trace %s (%s) mode=%s engine=%s" % (host, dest_ip, mode,
                                                  "native" if use_native else "system"))
    t0 = time.time()
    if use_native:
        if mode == "tcp":
            raise RuntimeError("native engine supports icmp/udp; use system engine for tcp")
        hops, reached = native_trace(job, dest_ip, max_hops, probes, rounds, float(timeout),
                                     mode, int(port), int(dscp))
    else:
        hops, reached = system_trace(job, host, max_hops, probes, float(timeout), mode, port, dscp)
    names = reverse_dns([h["ip"] for h in hops])
    for h in hops:
        h["host"] = names.get(h["ip"])
    try:
        src = socket.gethostbyname(socket.gethostname())
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((dest_ip, 9))
            src = s.getsockname()[0]
    except OSError:
        pass
    resp = [h for h in hops if h["recv"]]
    last = hops[-1] if hops else {}
    summary = {"target": host, "dest_ip": dest_ip, "source_ip": src, "reached": reached,
               "hops": len(hops), "mode": mode, "rounds": rounds,
               "dest_avg_ms": last.get("avg") if reached else None,
               "dest_loss_pct": last.get("loss_pct") if reached else None,
               "silent_hops": len(hops) - len(resp),
               "max_hop_avg_ms": max([h["avg"] for h in resp], default=None),
               "seconds": round(time.time() - t0, 2)}
    # largest latency jump between consecutive responding hops
    jump, prev = None, None
    for h in resp:
        if prev is not None and h["avg"] is not None:
            d = h["avg"] - prev["avg"]
            if jump is None or d > jump["delta_ms"]:
                jump = {"from": prev["ttl"], "to": h["ttl"], "delta_ms": round(d, 3)}
        prev = h
    summary["largest_jump"] = jump
    if not reached:
        status = "fail"
    elif (last.get("loss_pct") or 0) >= 10:
        status = "warn"
    else:
        status = "pass"
    return status, summary, {"hops": hops}
