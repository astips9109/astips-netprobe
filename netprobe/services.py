# Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved.
# Proprietary and confidential. Unauthorized copying, distribution or use is prohibited.
"""Basic service tests. Everything is implemented with the standard library so the
tool runs on a stock Kali install: DNS, NTP, ICMP, RADIUS (Cisco ISE), printing
(JetDirect/PJL, IPP, LPD), Active Directory / domain controller, TCP ports."""
import datetime
import hashlib
import hmac
import ipaddress
import os
import random
import re
import shutil
import socket
import ssl
import statistics
import struct
import subprocess
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor


def _stats(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return {"min": None, "avg": None, "max": None, "stdev": None}
    return {"min": round(min(vals), 3), "avg": round(sum(vals) / len(vals), 3),
            "max": round(max(vals), 3),
            "stdev": round(statistics.pstdev(vals), 3) if len(vals) > 1 else 0.0}


def mos(latency_ms, jitter_ms, loss_pct):
    """Estimated voice MOS (1-4.5) from one-way latency, jitter and loss - simplified ITU-T
    G.107 E-model as commonly used by network monitoring tools."""
    if latency_ms is None:
        return None
    eff = latency_ms + 2 * (jitter_ms or 0) + 10
    r = 93.2 - (eff / 40 if eff < 160 else (eff - 120) / 10) - 2.5 * (loss_pct or 0)
    r = max(0.0, min(100.0, r))
    return round(1 + 0.035 * r + 7e-6 * r * (r - 60) * (100 - r), 2)


def system_dns():
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                p = line.split()
                if len(p) >= 2 and p[0] == "nameserver":
                    return p[1]
    except OSError:
        pass
    return "127.0.0.1"


# ======================================================================= DNS
QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28,
          "SRV": 33, "ANY": 255}
QTYPE_NAMES = {v: k for k, v in QTYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def _enc_name(name):
    out = b""
    for label in name.strip(".").split("."):
        if label:
            out += bytes([len(label)]) + label.encode("idna")
    return out + b"\0"


def _dec_name(msg, off):
    labels, jumped, end, hops = [], False, off, 0
    while True:
        ln = msg[off]
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | msg[off + 1]
            if not jumped:
                end = off + 2
            off, jumped = ptr, True
            hops += 1
            if hops > 30:
                raise ValueError("DNS pointer loop")
            continue
        if ln == 0:
            if not jumped:
                end = off + 1
            break
        labels.append(msg[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += ln + 1
    return ".".join(labels) or ".", end


def dns_query_packet(name, qtype, qid=None, rd=True):
    qid = qid if qid is not None else random.randint(0, 0xFFFF)
    if qtype == "PTR" and not name.endswith(".arpa"):
        try:
            name = ipaddress.ip_address(name).reverse_pointer
        except ValueError:
            pass
    hdr = struct.pack("!HHHHHH", qid, 0x0100 if rd else 0, 1, 0, 0, 0)
    return qid, hdr + _enc_name(name) + struct.pack("!HH", QTYPES[qtype], 1)


def dns_parse(msg):
    qid, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", msg)
    off = 12
    for _ in range(qd):
        _, off = _dec_name(msg, off)
        off += 4
    records = []
    for section, n in (("answer", an), ("authority", ns), ("additional", ar)):
        for _ in range(n):
            rname, off = _dec_name(msg, off)
            rtype, _cls, ttl, rdlen = struct.unpack_from("!HHIH", msg, off)
            off += 10
            rd = msg[off:off + rdlen]
            t = QTYPE_NAMES.get(rtype, str(rtype))
            if rtype == 1 and rdlen == 4:
                val = socket.inet_ntoa(rd)
            elif rtype == 28 and rdlen == 16:
                val = socket.inet_ntop(socket.AF_INET6, rd)
            elif rtype in (2, 5, 12):
                val = _dec_name(msg, off)[0]
            elif rtype == 15:
                val = "%d %s" % (struct.unpack_from("!H", msg, off)[0], _dec_name(msg, off + 2)[0])
            elif rtype == 33:
                pr, w, port = struct.unpack_from("!HHH", msg, off)
                val = "%d %d %d %s" % (pr, w, port, _dec_name(msg, off + 6)[0])
            elif rtype == 16:
                parts, i = [], 0
                while i < len(rd):
                    parts.append(rd[i + 1:i + 1 + rd[i]].decode("utf-8", "replace"))
                    i += rd[i] + 1
                val = "".join(parts)
            elif rtype == 6:
                mn, o2 = _dec_name(msg, off)
                rn, o3 = _dec_name(msg, o2)
                serial = struct.unpack_from("!I", msg, o3)[0]
                val = "%s %s serial=%d" % (mn, rn, serial)
            else:
                val = rd.hex()
            off += rdlen
            if rtype != 41:  # skip OPT
                records.append({"section": section, "name": rname, "type": t, "ttl": ttl,
                                "value": val})
    return {"id": qid, "rcode": RCODES.get(flags & 0xF, str(flags & 0xF)),
            "aa": bool(flags & 0x0400), "tc": bool(flags & 0x0200), "ra": bool(flags & 0x0080),
            "records": records}


def dns_lookup(server, name, qtype="A", port=53, timeout=2.0, tcp=False):
    qid, pkt = dns_query_packet(name, qtype)
    t0 = time.time()
    if tcp:
        with socket.create_connection((server, port), timeout=timeout) as s:
            s.sendall(struct.pack("!H", len(pkt)) + pkt)
            ln = struct.unpack("!H", _recv_exact(s, 2))[0]
            resp = _recv_exact(s, ln)
    else:
        with socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET,
                           socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(pkt, (server, port))
            while True:
                resp, _ = s.recvfrom(4096)
                if struct.unpack_from("!H", resp)[0] == qid:
                    break
    ms = (time.time() - t0) * 1000
    r = dns_parse(resp)
    if r["tc"] and not tcp:
        return dns_lookup(server, name, qtype, port, timeout, tcp=True)
    r["ms"] = round(ms, 3)
    r["transport"] = "tcp" if tcp else "udp"
    return r


def _recv_exact(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            raise ConnectionError("connection closed")
        b += d
    return b


def test_dns(job, server="", names="example.com", qtype="A", count=3, port=53, tcp=False, **_):
    server = server.strip() or system_dns()
    names = [n.strip() for n in re.split(r"[\s,]+", names) if n.strip()]
    rows, lat = [], []
    for name in names:
        times, last, err = [], None, None
        for _i in range(max(1, int(count))):
            try:
                last = dns_lookup(server, name, qtype, int(port), tcp=bool(tcp))
                times.append(last["ms"])
            except (OSError, ValueError, struct.error) as e:
                err = str(e) or type(e).__name__
                times.append(None)
        ok = [t for t in times if t is not None]
        lat += ok
        row = {"name": name, "qtype": qtype, "rcode": last["rcode"] if last else "TIMEOUT",
               "answers": [r for r in (last or {}).get("records", []) if r["section"] == "answer"],
               "authoritative": last["aa"] if last else None,
               "loss_pct": round(100 * (len(times) - len(ok)) / len(times), 1),
               "latency": _stats(ok), "error": err if not ok else None}
        rows.append(row)
        job.log("%s %s -> %s %s (%s ms)" % (name, qtype, row["rcode"],
                                           ", ".join(a["value"] for a in row["answers"][:4]),
                                           row["latency"]["avg"]))
    failed = [r for r in rows if r["rcode"] not in ("NOERROR",)]
    status = "pass" if not failed else ("fail" if len(failed) == len(rows) else "warn")
    s = _stats(lat)
    return status, {"server": server, "queries": len(rows), "failed": len(failed),
                    "avg_ms": s["avg"], "max_ms": s["max"]}, {"rows": rows}


# ======================================================================= NTP
NTP_DELTA = 2208988800


def ntp_query(server, port=123, timeout=2.0):
    pkt = bytearray(48)
    pkt[0] = (0 << 6) | (4 << 3) | 3  # LI=0 VN=4 mode=client
    t1 = time.time()
    sec, frac = int(t1 + NTP_DELTA), int((t1 % 1) * 2 ** 32)
    struct.pack_into("!II", pkt, 40, sec, frac)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(bytes(pkt), (server, port))
        data, _ = s.recvfrom(1024)
    t4 = time.time()
    if len(data) < 48:
        raise ValueError("short NTP reply")
    li_vn_mode, stratum, poll, prec = struct.unpack_from("!BBbb", data)
    root_delay, root_disp = struct.unpack_from("!II", data, 4)
    refid = data[12:16]
    ts = lambda o: struct.unpack_from("!I", data, o)[0] - NTP_DELTA + struct.unpack_from("!I", data, o + 4)[0] / 2 ** 32  # noqa
    t2, t3, tref = ts(32), ts(40), ts(16)
    offset = ((t2 - t1) + (t3 - t4)) / 2
    delay = (t4 - t1) - (t3 - t2)
    if stratum <= 1:
        ref = refid.decode("ascii", "replace").strip("\0")
    else:
        ref = socket.inet_ntoa(refid)
    return {"stratum": stratum, "leap": li_vn_mode >> 6, "version": (li_vn_mode >> 3) & 7,
            "offset_ms": round(offset * 1000, 3), "delay_ms": round(delay * 1000, 3),
            "refid": ref, "root_delay_ms": round(root_delay / 65536 * 1000, 3),
            "root_dispersion_ms": round(root_disp / 65536 * 1000, 3),
            "precision": prec, "poll": poll,
            "ref_time": _iso(tref), "server_time": _iso(t3)}


def _iso(t):
    return datetime.datetime.fromtimestamp(max(t, 0), datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ")


def test_ntp(job, servers="pool.ntp.org", count=4, max_offset_ms=500, **_):
    rows, worst = [], "pass"
    for server in [x for x in re.split(r"[\s,]+", servers) if x]:
        samples, err = [], None
        for _i in range(max(1, int(count))):
            try:
                samples.append(ntp_query(server))
            except (OSError, ValueError) as e:
                err = str(e) or type(e).__name__
            time.sleep(0.2)
        if not samples:
            rows.append({"server": server, "status": "fail", "error": err or "no reply"})
            job.log("%s: no reply (%s)" % (server, err))
            worst = "fail"
            continue
        best = min(samples, key=lambda x: x["delay_ms"])
        st = "pass"
        if best["stratum"] == 0 or best["stratum"] >= 16 or best["leap"] == 3:
            st = "fail"
        elif abs(best["offset_ms"]) > float(max_offset_ms):
            st = "warn"
        if st == "fail" or (st == "warn" and worst == "pass"):
            worst = st
        row = dict(best, server=server, status=st, samples=len(samples),
                   offset=_stats([x["offset_ms"] for x in samples]),
                   delay=_stats([x["delay_ms"] for x in samples]))
        rows.append(row)
        job.log("%s stratum %d offset %.3f ms delay %.3f ms refid %s" % (
            server, best["stratum"], best["offset_ms"], best["delay_ms"], best["refid"]))
    ok = [r for r in rows if r["status"] != "fail"]
    return worst, {"servers": len(rows), "reachable": len(ok),
                   "max_abs_offset_ms": max([abs(r["offset_ms"]) for r in ok], default=None),
                   "avg_delay_ms": _stats([r["delay_ms"] for r in ok])["avg"]}, {"rows": rows}


# ======================================================================= ICMP
def _cksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def icmp_socket():
    """Raw socket if root / CAP_NET_RAW, else unprivileged ICMP datagram socket."""
    try:
        return socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP), True
    except PermissionError:
        return socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP), False


def ping_native(host, count=5, interval=0.5, size=56, timeout=1.5, dscp=0, ttl=64, cancel=None,
                on_reply=None):
    ip = socket.gethostbyname(host)
    s, raw = icmp_socket()
    if dscp:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, int(dscp) << 2)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, int(ttl))
    ident = os.getpid() & 0xFFFF
    rtts = []
    payload = os.urandom(max(0, int(size) - 8))
    for seq in range(int(count)):
        if cancel is not None and cancel.is_set():
            break
        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
        pkt = struct.pack("!d", time.time()) + payload
        pkt = struct.pack("!BBHHH", 8, 0, _cksum(hdr + pkt), ident, seq) + pkt
        t0 = time.time()
        s.sendto(pkt, (ip, 0))
        rtt, deadline = None, t0 + float(timeout)
        while time.time() < deadline:
            s.settimeout(max(0.01, deadline - time.time()))
            try:
                data, addr = s.recvfrom(65535)
            except socket.timeout:
                break
            if raw:
                data = data[(data[0] & 0x0F) * 4:]
            if len(data) < 8:
                continue
            typ, _c, _ck, rid, rseq = struct.unpack_from("!BBHHH", data)
            if typ == 0 and rseq == seq and (rid == ident or not raw) and addr[0] == ip:
                rtt = (time.time() - t0) * 1000
                break
        rtts.append(rtt)
        if on_reply:
            on_reply(seq, rtt)
        sl = float(interval) - (time.time() - t0)
        if sl > 0 and seq < int(count) - 1:
            time.sleep(sl)
    s.close()
    return ip, rtts


def ping_system(host, count=5, interval=0.5, size=56, timeout=1.5, dscp=0, **_):
    exe = shutil.which("ping")
    if not exe:
        raise RuntimeError("no ICMP permission and no ping binary - run NetProbe as root")
    cmd = [exe, "-n", "-c", str(int(count)), "-i", str(max(0.2, float(interval))),
           "-s", str(int(size)), "-W", str(max(1, int(float(timeout))))]
    if dscp:
        cmd += ["-Q", str(int(dscp) << 2)]
    out = subprocess.run(cmd + [host], capture_output=True, text=True,
                         timeout=int(count) * (float(interval) + float(timeout)) + 10).stdout
    ip = re.search(r"PING \S+ \(([\d.]+)\)", out)
    got = {int(m.group(1)): float(m.group(2))
           for m in re.finditer(r"icmp_seq=(\d+) .*time=([\d.]+)", out)}
    return (ip.group(1) if ip else host), [got.get(i + 1) for i in range(int(count))]


def test_icmp(job, hosts="8.8.8.8", count=10, interval=0.5, size=56, dscp=0, timeout=1.5, **_):
    rows, worst = [], "pass"
    targets = [h for h in re.split(r"[\s,]+", hosts) if h]

    def one(h):
        series = []
        try:
            try:
                ip, rtts = ping_native(h, count, interval, size, timeout, dscp, cancel=job.cancel,
                                       on_reply=lambda seq, r: series.append(r))
                method = "native"
            except PermissionError:
                ip, rtts = ping_system(h, count, interval, size, timeout, dscp)
                method = "ping"
        except (OSError, RuntimeError) as e:
            return {"host": h, "status": "fail", "error": str(e), "loss_pct": 100.0}
        ok = [r for r in rtts if r is not None]
        loss = round(100.0 * (len(rtts) - len(ok)) / max(len(rtts), 1), 1)
        jit = (sum(abs(ok[i] - ok[i - 1]) for i in range(1, len(ok))) / (len(ok) - 1)) if len(ok) > 1 else 0
        st = "pass" if loss == 0 else ("warn" if loss < 50 else "fail")
        st_rtt = _stats(ok)
        return {"host": h, "ip": ip, "method": method, "sent": len(rtts), "received": len(ok),
                "loss_pct": loss, "rtt": st_rtt, "jitter_ms": round(jit, 3),
                "mos": mos(st_rtt["avg"] / 2, jit, loss) if ok else None,
                "series": [round(r, 3) if r is not None else None for r in rtts], "status": st}

    with ThreadPoolExecutor(max_workers=min(16, len(targets) or 1)) as ex:
        for r in ex.map(one, targets):
            rows.append(r)
            job.log("%s: loss %s%% avg %s ms" % (r["host"], r["loss_pct"],
                                                 r.get("rtt", {}).get("avg")))
            job.progress = {"rows": rows}
            if r["status"] == "fail" or (r["status"] == "warn" and worst == "pass"):
                worst = r["status"]
    ok = [r for r in rows if r.get("received")]
    return worst, {"hosts": len(rows), "reachable": len(ok),
                   "avg_ms": _stats([r["rtt"]["avg"] for r in ok])["avg"],
                   "max_loss_pct": max([r["loss_pct"] for r in rows], default=0),
                   "min_mos": min([r["mos"] for r in rows if r.get("mos") is not None], default=None)}, \
        {"rows": rows}


# ======================================================================= RADIUS
RAD_CODES = {1: "Access-Request", 2: "Access-Accept", 3: "Access-Reject", 4: "Accounting-Request",
             5: "Accounting-Response", 11: "Access-Challenge", 12: "Status-Server"}
RAD_ATTRS = {1: "User-Name", 4: "NAS-IP-Address", 5: "NAS-Port", 6: "Service-Type",
             8: "Framed-IP-Address", 11: "Filter-Id", 18: "Reply-Message", 24: "State",
             25: "Class", 26: "Vendor-Specific", 27: "Session-Timeout", 30: "Called-Station-Id",
             31: "Calling-Station-Id", 32: "NAS-Identifier", 61: "NAS-Port-Type",
             64: "Tunnel-Type", 65: "Tunnel-Medium-Type", 79: "EAP-Message",
             80: "Message-Authenticator", 81: "Tunnel-Private-Group-ID"}
SERVICE_TYPES = {"login": 1, "framed": 2, "admin": 6, "call-check": 10}


def _rad_attr(t, v):
    if isinstance(v, int):
        v = struct.pack("!I", v)
    elif isinstance(v, str):
        v = v.encode()
    return bytes([t, len(v) + 2]) + v


def _pap_hide(password, secret, authenticator):
    p = password.encode()
    p += b"\0" * (16 - len(p) % 16 if len(p) % 16 or not p else 0)
    out, last = b"", authenticator
    for i in range(0, len(p), 16):
        h = hashlib.md5(secret + last).digest()
        block = bytes(a ^ b for a, b in zip(p[i:i + 16], h))
        out += block
        last = block
    return out


def radius_request(server, secret, username="", password="", port=1812, mode="pap",
                   nas_ip="", nas_identifier="netprobe", service_type="framed", mac="",
                   timeout=3.0, retries=2):
    secret_b = secret.encode()
    ident = random.randint(0, 255)
    auth = os.urandom(16)
    if mode == "status":
        code = 12
        attrs = b""
    else:
        code = 1
        if mode == "mab":
            m = re.sub(r"[^0-9a-fA-F]", "", mac or username).lower()
            username = password = m
            mac_fmt = "-".join(m[i:i + 2] for i in range(0, 12, 2)).upper()
            attrs = _rad_attr(31, mac_fmt) + _rad_attr(6, 10)
        else:
            attrs = _rad_attr(6, SERVICE_TYPES.get(service_type, 2))
        attrs += _rad_attr(1, username) + _rad_attr(2, _pap_hide(password, secret_b, auth))
        attrs += _rad_attr(5, 0) + _rad_attr(61, 15) + _rad_attr(30, "00-00-5E-00-53-00:netprobe")
    if not nas_ip:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as t:
                t.connect((server, port))
                nas_ip = t.getsockname()[0]
        except OSError:
            nas_ip = "0.0.0.0"
    attrs += _rad_attr(4, socket.inet_aton(nas_ip)) + _rad_attr(32, nas_identifier)
    attrs += bytes([80, 18]) + b"\0" * 16
    length = 20 + len(attrs)
    pkt = struct.pack("!BBH", code, ident, length) + auth + attrs
    ma = hmac.new(secret_b, pkt, hashlib.md5).digest()
    pkt = pkt[:-16] + ma
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        for attempt in range(retries + 1):
            t0 = time.time()
            s.sendto(pkt, (server, int(port)))
            try:
                while True:
                    data, _ = s.recvfrom(4096)
                    if len(data) >= 20 and data[1] == ident:
                        break
                ms = (time.time() - t0) * 1000
                break
            except socket.timeout:
                if attempt == retries:
                    return {"result": "Timeout", "nas_ip": nas_ip, "attempts": attempt + 1}
    rcode, _rid, rlen = struct.unpack_from("!BBH", data)
    resp_auth = data[4:20]
    expect = hashlib.md5(data[:4] + auth + data[20:rlen] + secret_b).digest()
    attrs_out, off = [], 20
    while off + 2 <= rlen:
        t, ln = data[off], data[off + 1]
        if ln < 2:
            break
        v = data[off + 2:off + ln]
        name = RAD_ATTRS.get(t, "Attr-%d" % t)
        if t == 26 and len(v) >= 6:
            vid = struct.unpack("!I", v[:4])[0]
            sub = v[6:].decode("utf-8", "replace")
            val = ("cisco-av-pair: " if vid == 9 else "vendor %d: " % vid) + sub
        elif t in (18, 11, 81, 1, 30, 31, 32):
            val = v.decode("utf-8", "replace").lstrip("\x00\x01")
        elif t in (5, 6, 27, 61, 64, 65) and len(v) == 4:
            val = struct.unpack("!I", v)[0]
        elif t == 8 and len(v) == 4:
            val = socket.inet_ntoa(v)
        else:
            val = v.hex()
        if t != 80:
            attrs_out.append({"type": t, "name": name, "value": val})
        off += ln
    return {"result": RAD_CODES.get(rcode, str(rcode)), "code": rcode, "ms": round(ms, 3),
            "secret_ok": resp_auth == expect, "attributes": attrs_out, "nas_ip": nas_ip}


def test_radius(job, servers="", secret="", username="", password="", port=1812, mode="pap",
                service_type="framed", mac="", nas_ip="", nas_identifier="netprobe",
                expect="Access-Accept", **_):
    rows, worst = [], "pass"
    for server in [x for x in re.split(r"[\s,]+", servers) if x]:
        job.log("RADIUS %s -> %s:%s user=%s" % (mode, server, port, username or mac))
        try:
            r = radius_request(server, secret, username, password, int(port), mode, nas_ip,
                               nas_identifier, service_type, mac)
        except OSError as e:
            r = {"result": "Error", "error": str(e)}
        r["server"] = server
        if r["result"] in ("Timeout", "Error"):
            r["status"] = "fail"
            r["hint"] = ("No reply. On ISE check: NAD/IP defined under Network Devices, "
                         "shared secret, UDP %s permitted, and the Live Logs for 5405/11007 "
                         "events." % port)
        elif not r.get("secret_ok"):
            r["status"] = "fail"
            r["hint"] = "Response authenticator invalid - shared secret mismatch."
        elif mode == "status" or r["result"] == expect:
            r["status"] = "pass"
        elif r["result"] in ("Access-Reject", "Access-Accept", "Access-Challenge"):
            r["status"] = "warn"
            r["hint"] = ("Server is up and the secret is correct, but the result was %s "
                         "(expected %s). Check the ISE policy set / identity store."
                         % (r["result"], expect))
        else:
            r["status"] = "fail"
        rows.append(r)
        job.log("%s: %s %s ms" % (server, r["result"], r.get("ms")))
        if r["status"] == "fail" or (r["status"] == "warn" and worst == "pass"):
            worst = r["status"]
    return worst, {"servers": len(rows), "results": {r["server"]: r["result"] for r in rows},
                   "avg_ms": _stats([r.get("ms") for r in rows])["avg"]}, {"rows": rows}


# ======================================================================= TCP ports
def tcp_check(host, port, timeout=2.0):
    t0 = time.time()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return {"port": int(port), "open": True, "ms": round((time.time() - t0) * 1000, 3)}
    except socket.timeout:
        return {"port": int(port), "open": False, "error": "timeout (filtered?)"}
    except OSError as e:
        return {"port": int(port), "open": False, "error": e.strerror or str(e)}


def parse_ports(spec):
    out = []
    for part in re.split(r"[\s,]+", str(spec)):
        if "-" in part:
            a, b = part.split("-", 1)
            out += list(range(int(a), min(int(b), 65535) + 1))
        elif part.isdigit():
            out.append(int(part))
    return sorted(set(p for p in out if 0 < p < 65536))[:2048]


def test_ports(job, hosts="", ports="22,53,80,443", timeout=2.0, **_):
    targets = [h for h in re.split(r"[\s,]+", hosts) if h]
    plist = parse_ports(ports)
    rows = []
    with ThreadPoolExecutor(max_workers=64) as ex:
        for h in targets:
            res = list(ex.map(lambda p: tcp_check(h, p, float(timeout)), plist))
            rows.append({"host": h, "ports": res, "open": [r["port"] for r in res if r["open"]]})
            job.log("%s open: %s" % (h, rows[-1]["open"]))
    total_open = sum(len(r["open"]) for r in rows)
    status = "pass" if total_open == len(plist) * len(targets) else ("warn" if total_open else "fail")
    return status, {"hosts": len(rows), "ports": len(plist), "open": total_open}, {"rows": rows}


# ======================================================================= Printing
IPP_STATES = {3: "idle", 4: "processing", 5: "stopped"}


def ipp_get_attributes(host, port=631, path="/ipp/print", timeout=4.0, tls=False):
    attrs = (b"\x01\x47\x00\x12attributes-charset\x00\x05utf-8"
             b"\x48\x00\x1battributes-natural-language\x00\x05en-us")
    uri = ("ipps" if tls else "ipp") + "://%s:%d%s" % (host, port, path)
    attrs += b"\x45\x00\x0bprinter-uri" + struct.pack("!H", len(uri)) + uri.encode()
    body = b"\x02\x00\x00\x0b" + struct.pack("!I", 1) + attrs + b"\x03"
    req = ("POST %s HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: application/ipp\r\n"
           "Content-Length: %d\r\nConnection: close\r\n\r\n" % (path, host, port, len(body))).encode() + body
    t0 = time.time()
    s = socket.create_connection((host, port), timeout=timeout)
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname=host)
    with s:
        s.sendall(req)
        resp = b""
        try:
            while True:
                d = s.recv(65536)
                if not d:
                    break
                resp += d
        except socket.timeout:
            pass
    ms = (time.time() - t0) * 1000
    head, _, body = resp.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("latin1")
    if b"chunked" in head.lower():
        raw, body = body, b""
        while raw:
            ln, _, rest = raw.partition(b"\r\n")
            n = int(ln.split(b";")[0] or b"0", 16)
            if n == 0:
                break
            body += rest[:n]
            raw = rest[n + 2:]
    out = {"http": status_line, "ms": round(ms, 3)}
    if len(body) < 8:
        return out
    out["ipp_status"] = "0x%04x" % struct.unpack_from("!H", body, 2)[0]
    off, name, want = 8, "", {"printer-make-and-model", "printer-state", "printer-state-reasons",
                              "printer-name", "printer-info", "printer-location",
                              "printer-is-accepting-jobs", "queued-job-count",
                              "printer-firmware-string-version", "printer-uuid"}
    while off < len(body):
        tag = body[off]
        off += 1
        if tag < 0x10:
            if tag == 0x03:
                break
            continue
        nl = struct.unpack_from("!H", body, off)[0]
        off += 2
        n = body[off:off + nl].decode("utf-8", "replace")
        off += nl
        vl = struct.unpack_from("!H", body, off)[0]
        off += 2
        v = body[off:off + vl]
        off += vl
        name = n or name
        if name not in want:
            continue
        if tag in (0x21, 0x23) and vl == 4:
            val = struct.unpack("!i", v)[0]
            if name == "printer-state":
                val = IPP_STATES.get(val, val)
        elif tag == 0x22:
            val = bool(v[0]) if v else None
        else:
            val = v.decode("utf-8", "replace")
        if n:
            out[name] = val
        else:
            out[name] = "%s, %s" % (out[name], val)
    return out


def pjl_status(host, port=9100, timeout=4.0):
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(b"\x1b%-12345X@PJL INFO STATUS\r\n@PJL INFO ID\r\n\x1b%-12345X")
        buf, t_end = b"", time.time() + timeout
        s.settimeout(1.0)
        while time.time() < t_end:
            try:
                d = s.recv(4096)
            except socket.timeout:
                if buf:
                    break
                continue
            if not d:
                break
            buf += d
    txt = buf.replace(b"\x0c", b"").decode("latin1", "replace").strip()
    res = {"raw": txt[:800]}
    m = re.search(r"DISPLAY=\"([^\"]*)\"", txt)
    if m:
        res["display"] = m.group(1)
    m = re.search(r"CODE=(\d+)", txt)
    if m:
        res["code"] = int(m.group(1))
    m = re.search(r"@PJL INFO ID\s*\r?\n\"?([^\"\r\n]+)", txt)
    if m:
        res["id"] = m.group(1)
    return res


def lpd_queue(host, queue="lp", port=515, timeout=4.0):
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(b"\x03" + queue.encode() + b"\n")
        buf = b""
        s.settimeout(timeout)
        try:
            while True:
                d = s.recv(4096)
                if not d:
                    break
                buf += d
        except socket.timeout:
            pass
    return buf.decode("latin1", "replace").strip()[:800]


def test_print(job, hosts="", ipp_path="/ipp/print", lpd_queue_name="lp", **_):
    rows, worst = [], "pass"
    for h in [x for x in re.split(r"[\s,]+", hosts) if x]:
        ports = {p: tcp_check(h, p, 2.0) for p in (9100, 515, 631, 443, 80, 445, 161)}
        row = {"host": h, "ports": list(ports.values()), "services": {}}
        if ports[9100]["open"]:
            try:
                row["services"]["jetdirect_pjl"] = pjl_status(h)
            except OSError as e:
                row["services"]["jetdirect_pjl"] = {"error": str(e)}
        for p, tls in ((631, False), (443, True)):
            if ports[p]["open"]:
                for path in (ipp_path, "/ipp/print", "/ipp", "/printers/" + lpd_queue_name):
                    try:
                        r = ipp_get_attributes(h, p, path, tls=tls)
                    except (OSError, ValueError, struct.error) as e:
                        r = {"error": str(e)}
                    if r.get("printer-state") or r.get("printer-make-and-model"):
                        r["path"] = path
                        row["services"]["ipps" if tls else "ipp"] = r
                        break
                    row["services"].setdefault("ipps" if tls else "ipp", r)
                if row["services"].get("ipp", {}).get("printer-state"):
                    break
        if ports[515]["open"]:
            try:
                row["services"]["lpd"] = {"queue": lpd_queue_name, "state": lpd_queue(h, lpd_queue_name)}
            except OSError as e:
                row["services"]["lpd"] = {"error": str(e)}
        print_ports = [p for p in (9100, 515, 631) if ports[p]["open"]]
        ipp = row["services"].get("ipp") or row["services"].get("ipps") or {}
        row["model"] = ipp.get("printer-make-and-model") or row["services"].get(
            "jetdirect_pjl", {}).get("id")
        row["state"] = ipp.get("printer-state") or row["services"].get(
            "jetdirect_pjl", {}).get("display")
        row["status"] = "fail" if not print_ports else ("warn" if ipp.get("printer-state") == "stopped"
                                                        else "pass")
        rows.append(row)
        job.log("%s print ports open %s model=%s state=%s" % (h, print_ports, row["model"],
                                                               row["state"]))
        if row["status"] == "fail" or (row["status"] == "warn" and worst == "pass"):
            worst = row["status"]
    return worst, {"printers": len(rows), "reachable": len([r for r in rows if r["status"] != "fail"])}, \
        {"rows": rows}


# ======================================================================= LDAP / AD
def _ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _ber(tag, content):
    return bytes([tag]) + _ber_len(len(content)) + content


def _ber_int(tag, v):
    return _ber(tag, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


def _ber_read(buf, off):
    tag = buf[off]
    ln = buf[off + 1]
    off += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[off:off + n], "big")
        off += n
    return tag, buf[off:off + ln], off + ln


def ldap_rootdse_packet(msgid=1):
    attrs = ["dnsHostName", "defaultNamingContext", "rootDomainNamingContext", "serverName",
             "domainFunctionality", "forestFunctionality", "domainControllerFunctionality",
             "currentTime", "isGlobalCatalogReady", "isSynchronized", "supportedLDAPVersion",
             "ldapServiceName", "supportedSASLMechanisms"]
    req = (_ber(0x04, b"") + _ber_int(0x0A, 0) + _ber_int(0x0A, 0) + _ber_int(0x02, 0)
           + _ber_int(0x02, 0) + _ber(0x01, b"\x00") + _ber(0x87, b"objectClass")
           + _ber(0x30, b"".join(_ber(0x04, a.encode()) for a in attrs)))
    return _ber(0x30, _ber_int(0x02, msgid) + _ber(0x63, req))


def ldap_parse(buf):
    """Return (attrs dict, done bool) from a buffer of LDAPMessages."""
    out, off, done = {}, 0, False
    while off < len(buf):
        try:
            tag, msg, nxt = _ber_read(buf, off)
        except IndexError:
            break
        if nxt > len(buf):
            break
        off = nxt
        _t, _id, o = _ber_read(msg, 0)
        op, body, _ = _ber_read(msg, o)
        if op == 0x64:
            _t, _dn, o2 = _ber_read(body, 0)
            _t, alist, _ = _ber_read(body, o2)
            o3 = 0
            while o3 < len(alist):
                _t, pa, o3 = _ber_read(alist, o3)
                _t, name, o4 = _ber_read(pa, 0)
                _t, vals, _ = _ber_read(pa, o4)
                vs, o5 = [], 0
                while o5 < len(vals):
                    _t, v, o5 = _ber_read(vals, o5)
                    vs.append(v.decode("utf-8", "replace"))
                out[name.decode()] = vs if len(vs) > 1 else (vs[0] if vs else "")
        elif op == 0x65:
            done = True
    return out, done


def ldap_rootdse(host, port=389, udp=False, timeout=3.0):
    pkt = ldap_rootdse_packet()
    t0 = time.time()
    if udp:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(pkt, (host, port))
            data, _ = s.recvfrom(65535)
        attrs, _ = ldap_parse(data)
    else:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(pkt)
            data = b""
            while True:
                d = s.recv(65536)
                if not d:
                    break
                data += d
                attrs, done = ldap_parse(data)
                if done:
                    break
        attrs, _ = ldap_parse(data)
    attrs["_ms"] = round((time.time() - t0) * 1000, 3)
    return attrs


def tls_probe(host, port, timeout=3.0):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    t0 = time.time()
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            return {"tls": s.version(), "cipher": s.cipher()[0],
                    "ms": round((time.time() - t0) * 1000, 3),
                    "cert_bytes": len(s.getpeercert(binary_form=True) or b"")}


FUNC_LEVELS = {"0": "2000", "1": "2003 interim", "2": "2003", "3": "2008", "4": "2008 R2",
               "5": "2012", "6": "2012 R2", "7": "2016+", "10": "2025"}
DC_PORTS = {53: "DNS", 88: "Kerberos", 135: "RPC Endpoint Mapper", 139: "NetBIOS Session",
            389: "LDAP", 445: "SMB", 464: "Kerberos kpasswd", 636: "LDAPS", 3268: "Global Catalog",
            3269: "Global Catalog SSL", 9389: "AD Web Services", 5985: "WinRM"}


def test_ad(job, domain="", dcs="", dns_server="", **_):
    domain = domain.strip().lower()
    dns_server = dns_server.strip() or system_dns()
    result = {"domain": domain, "dns_server": dns_server, "srv": {}, "dcs": []}
    discovered = []
    if domain:
        for rec in ("_ldap._tcp.dc._msdcs.", "_kerberos._tcp.", "_kpasswd._tcp.", "_gc._tcp.",
                    "_ldap._tcp.pdc._msdcs.", "_kerberos._udp."):
            name = rec + domain
            try:
                r = dns_lookup(dns_server, name, "SRV")
                ans = [a["value"] for a in r["records"] if a["type"] == "SRV"]
                result["srv"][name] = {"rcode": r["rcode"], "records": ans, "ms": r["ms"]}
                for a in ans:
                    tgt = a.split()[-1].rstrip(".")
                    if rec.startswith("_ldap._tcp.dc") and tgt not in discovered:
                        discovered.append(tgt)
            except (OSError, ValueError, struct.error) as e:
                result["srv"][name] = {"rcode": "TIMEOUT", "error": str(e), "records": []}
            job.log("SRV %s -> %s" % (name, result["srv"][name].get("records") or
                                      result["srv"][name]["rcode"]))
    targets = [d for d in re.split(r"[\s,]+", dcs) if d] or discovered[:4]
    if not targets:
        return "fail", {"error": "no domain controllers given or discovered via DNS SRV"}, result
    worst = "pass"
    for dc in targets:
        row = {"dc": dc}
        try:
            dc_ip = dc if re.match(r"^[\d.]+$", dc) else dns_lookup(dns_server, dc, "A")["records"][0]["value"]
        except (OSError, IndexError, ValueError, struct.error):
            try:
                dc_ip = socket.gethostbyname(dc)
            except OSError:
                row.update(status="fail", error="cannot resolve")
                result["dcs"].append(row)
                worst = "fail"
                continue
        row["ip"] = dc_ip
        with ThreadPoolExecutor(max_workers=16) as ex:
            checks = list(ex.map(lambda p: dict(tcp_check(dc_ip, p, 2.0), service=DC_PORTS[p]),
                                 DC_PORTS))
        row["ports"] = checks
        try:
            dse = ldap_rootdse(dc_ip)
            ms = dse.pop("_ms")
            if not dse:
                raise ValueError("rootDSE query returned no attributes")
            for k in ("domainFunctionality", "forestFunctionality", "domainControllerFunctionality"):
                if k in dse:
                    dse[k] = "%s (%s)" % (dse[k], FUNC_LEVELS.get(dse[k], "?"))
            row["ldap"] = {"ms": ms, "rootDSE": dse}
            ct = dse.get("currentTime")
            if ct:
                dct = datetime.datetime.strptime(ct[:14], "%Y%m%d%H%M%S").replace(
                    tzinfo=datetime.timezone.utc)
                row["clock_skew_s"] = round(
                    (datetime.datetime.now(datetime.timezone.utc) - dct).total_seconds(), 1)
        except (OSError, ValueError, IndexError) as e:
            row["ldap"] = {"error": str(e) or type(e).__name__}
        try:
            c = ldap_rootdse(dc_ip, udp=True)
            row["cldap_udp389"] = {"ok": True, "ms": c.pop("_ms")}
        except (OSError, ValueError, IndexError) as e:
            row["cldap_udp389"] = {"ok": False, "error": str(e) or "timeout"}
        for p in (636, 3269):
            try:
                row["tls_%d" % p] = tls_probe(dc_ip, p)
            except (OSError, ssl.SSLError) as e:
                row["tls_%d" % p] = {"error": str(e)}
        try:
            row["ntp"] = ntp_query(dc_ip)
        except (OSError, ValueError) as e:
            row["ntp"] = {"error": str(e) or "timeout"}
        if domain:
            try:
                r = dns_lookup(dc_ip, domain, "A")
                row["dns_service"] = {"rcode": r["rcode"], "ms": r["ms"],
                                      "answers": [a["value"] for a in r["records"] if a["type"] == "A"]}
            except (OSError, ValueError, struct.error) as e:
                row["dns_service"] = {"error": str(e) or "timeout"}
        critical = {88, 389, 445}
        closed = [c["port"] for c in checks if not c["open"]]
        problems = []
        if critical & set(closed):
            problems.append("critical ports closed: %s" % sorted(critical & set(closed)))
        optional_closed = sorted(set(closed) - critical)
        if optional_closed:
            problems.append("closed: %s" % ", ".join("%d %s" % (p, DC_PORTS[p]) for p in optional_closed))
        if "error" in row["ldap"]:
            problems.append("LDAP rootDSE failed")
        if abs(row.get("clock_skew_s", 0)) > 300:
            problems.append("clock skew > 5 min (Kerberos will fail)")
        row["problems"] = problems
        hard_fail = bool(critical & set(closed)) or "error" in row["ldap"]
        row["status"] = "fail" if hard_fail else ("warn" if problems else "pass")
        if row["status"] == "fail" or (row["status"] == "warn" and worst == "pass"):
            worst = row["status"]
        result["dcs"].append(row)
        job.log("DC %s (%s): %s %s" % (dc, dc_ip, row["status"], "; ".join(problems)))
        job.progress = {"dcs": result["dcs"]}
    if domain and not discovered:
        worst = "warn" if worst == "pass" else worst
    return worst, {"domain": domain, "dcs_tested": len(result["dcs"]),
                   "dcs_discovered": len(discovered),
                   "healthy": len([d for d in result["dcs"] if d.get("status") == "pass"])}, result


# ======================================================================= HTTP(S)
def http_probe(url, method="GET", timeout=10.0, verify=True, match="", max_bytes=5 * 1024 * 1024,
               headers=None):
    if "://" not in url:
        url = "https://" + url
    u = urllib.parse.urlsplit(url)
    https = u.scheme == "https"
    host, port = u.hostname, u.port or (443 if https else 80)
    path = (u.path or "/") + ("?" + u.query if u.query else "")
    out = {"url": url, "host": host, "port": port}
    t0 = time.perf_counter()
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    t_dns = time.perf_counter()
    ip = infos[0][4][0]
    out.update(ip=ip, dns_ms=round((t_dns - t0) * 1000, 2))
    sock = socket.create_connection((ip, port), timeout=timeout)
    t_conn = time.perf_counter()
    out["connect_ms"] = round((t_conn - t_dns) * 1000, 2)
    t_tls = t_conn
    try:
        if https:
            ctx = ssl.create_default_context()
            if not verify:
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            try:
                sock = ctx.wrap_socket(sock, server_hostname=host)
            except ssl.SSLCertVerificationError as e:
                out["cert_error"] = e.verify_message or str(e)
                sock.close()
                sock = socket.create_connection((ip, port), timeout=timeout)
                ctx2 = ssl.create_default_context()
                ctx2.check_hostname, ctx2.verify_mode = False, ssl.CERT_NONE
                t_conn = time.perf_counter()
                sock = ctx2.wrap_socket(sock, server_hostname=host)
            t_tls = time.perf_counter()
            out["tls_ms"] = round((t_tls - t_conn) * 1000, 2)
            out["tls_version"], out["cipher"] = sock.version(), sock.cipher()[0]
            cert = sock.getpeercert() or _decode_der(sock.getpeercert(binary_form=True))
            if cert:
                exp = ssl.cert_time_to_seconds(cert["notAfter"])
                out["cert_days_left"] = round((exp - time.time()) / 86400, 1)
                out["cert_expires"] = cert["notAfter"]
                out["cert_subject"] = dict(x[0] for x in cert.get("subject", ())).get("commonName")
                out["cert_issuer"] = dict(x[0] for x in cert.get("issuer", ())).get("organizationName")
                out["cert_san"] = [v for k, v in cert.get("subjectAltName", ())][:10]
        req = "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: AST-IP-NetProbe/2.0\r\nAccept: */*\r\n" \
              "Accept-Encoding: identity\r\nConnection: close\r\n" % (method, path, host)
        for k, v in (headers or {}).items():
            req += "%s: %s\r\n" % (k, v)
        sock.sendall((req + "\r\n").encode())
        t_sent = time.perf_counter()
        first = sock.recv(65536)
        t_first = time.perf_counter()
        body, total = [first], len(first)
        while total < max_bytes:
            d = sock.recv(65536)
            if not d:
                break
            body.append(d)
            total += len(d)
        t_end = time.perf_counter()
    finally:
        sock.close()
    raw = b"".join(body)
    head, _, payload = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin1").split("\r\n")
    parts = lines[0].split(" ", 2)
    out["status_code"] = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
    out["reason"] = parts[2] if len(parts) > 2 else ""
    hdrs = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    out.update(server=hdrs.get("server"), content_type=hdrs.get("content-type"),
               location=hdrs.get("location"), bytes=len(payload),
               wait_ms=round((t_first - t_sent) * 1000, 2),
               receive_ms=round((t_end - t_first) * 1000, 2),
               ttfb_ms=round((t_first - t0) * 1000, 2), total_ms=round((t_end - t0) * 1000, 2),
               throughput_kbps=round(len(raw) * 8 / max(t_end - t_first, 1e-6) / 1000, 1))
    if match:
        out["match_found"] = match.encode() in payload
    return out


def _decode_der(der):
    """Parse a certificate we could not verify (self-signed, expired...) so expiry and
    subject are still reported. Uses CPython's internal decoder via a temp PEM file."""
    if not der:
        return {}
    import tempfile
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
            name = f.name
        return ssl._ssl._test_decode_cert(name)  # noqa - private but stable since py2.7
    except Exception:  # noqa
        return {}
    finally:
        try:
            os.unlink(name)
        except (OSError, UnboundLocalError):
            pass


def _status_ok(code, spec):
    for part in str(spec or "200-399").split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            if int(a) <= code <= int(b):
                return True
        elif part.isdigit() and int(part) == code:
            return True
    return False


def test_http(job, urls="", method="GET", expect_status="200-399", verify_tls=True, match="",
              timeout=10, warn_ms=2000, **_):
    rows, worst = [], "pass"
    for url in [x for x in re.split(r"[\s,]+", urls) if x]:
        try:
            r = http_probe(url, method, float(timeout), bool(verify_tls), match)
        except (OSError, ssl.SSLError, ValueError) as e:
            r = {"url": url, "error": str(e) or type(e).__name__}
        problems = []
        if r.get("error"):
            problems.append(r["error"])
        else:
            if r.get("status_code") is None or not _status_ok(r["status_code"], expect_status):
                problems.append("HTTP %s not in %s" % (r.get("status_code"), expect_status))
            if r.get("cert_error"):
                problems.append("certificate: %s" % r["cert_error"])
            if match and not r.get("match_found"):
                problems.append("content %r not found" % match)
        warns = []
        if r.get("cert_days_left") is not None and r["cert_days_left"] < 30:
            warns.append("certificate expires in %.0f days" % r["cert_days_left"])
        if r.get("total_ms") and r["total_ms"] > float(warn_ms):
            warns.append("slow response %.0f ms" % r["total_ms"])
        r["status"] = "fail" if problems else ("warn" if warns else "pass")
        r["problems"] = problems + warns
        rows.append(r)
        job.log("%s -> %s %s ms %s" % (url, r.get("status_code"), r.get("total_ms"), "; ".join(r["problems"])))
        if r["status"] == "fail" or (r["status"] == "warn" and worst == "pass"):
            worst = r["status"]
    ok = [r for r in rows if not r.get("error")]
    tot = [r["total_ms"] for r in ok if r.get("total_ms") is not None]
    return worst, {"urls": len(rows), "ok": len([r for r in rows if r["status"] != "fail"]),
                   "avg_total_ms": _stats(tot)["avg"], "max_total_ms": _stats(tot)["max"],
                   "avg_ttfb_ms": _stats([r.get("ttfb_ms") for r in ok])["avg"],
                   "min_cert_days": min([r["cert_days_left"] for r in ok if r.get("cert_days_left") is not None],
                                        default=None)}, {"rows": rows}


# ======================================================================= Path MTU
IP_MTU_DISCOVER, IP_PMTUDISC_PROBE, IP_MTU = 10, 3, 14


def pmtu_probe(ip, size, timeout, sock, raw, ident, seq):
    """Send a DF ICMP echo of total IP length `size`. -> ('ok'|'frag'|'timeout'|'local', mtu, frm)"""
    payload = b"\x00" * max(0, size - 28)
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    pkt = struct.pack("!BBHHH", 8, 0, _cksum(hdr + payload), ident, seq) + payload
    try:
        sock.sendto(pkt, (ip, 0))
    except OSError as e:
        if e.errno == 90:  # EMSGSIZE: bigger than local interface / cached PMTU
            return "local", None, None
        raise
    deadline = time.time() + timeout
    while time.time() < deadline:
        sock.settimeout(max(0.01, deadline - time.time()))
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            break
        if raw:
            data = data[(data[0] & 0x0F) * 4:]
        if len(data) < 8:
            continue
        typ, code = data[0], data[1]
        if typ == 0 and struct.unpack_from("!H", data, 6)[0] == seq:
            return "ok", None, addr[0]
        if typ == 3 and code == 4 and len(data) >= 36:
            inner = data[8:]
            iihl = (inner[0] & 0x0F) * 4
            if socket.inet_ntoa(inner[16:20]) == ip and struct.unpack_from("!H", inner, iihl + 6)[0] == seq:
                return "frag", struct.unpack_from("!H", data, 6)[0], addr[0]
    return "timeout", None, None


def test_mtu(job, hosts="", max_mtu=9000, timeout=1.0, **_):
    rows, worst = [], "pass"
    for h in [x for x in re.split(r"[\s,]+", hosts) if x]:
        try:
            ip = socket.gethostbyname(h)
        except OSError as e:
            rows.append({"host": h, "status": "fail", "error": str(e)})
            worst = "fail"
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.connect((ip, 9))
            try:
                iface_mtu = u.getsockopt(socket.IPPROTO_IP, IP_MTU)
            except OSError:
                iface_mtu = 1500
        sock, raw = icmp_socket()
        sock.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE)
        ident, seq = os.getpid() & 0xFFFF, 0
        hi = min(int(max_mtu), iface_mtu)
        steps, frag_from, black_hole, reachable = [], None, False, False
        # baseline: small packet must get through
        for _try in range(2):
            seq += 1
            res, _m, _f = pmtu_probe(ip, 84, float(timeout), sock, raw, ident, seq)
            if res == "ok":
                reachable = True
                break
        if reachable:
            # try full interface MTU first (common case: 1 probe)
            cand = hi
            lo_ok = 84
            while lo_ok < hi:
                res = None
                for _try in range(2):
                    seq += 1
                    res, nh, frm = pmtu_probe(ip, cand, float(timeout), sock, raw, ident, seq)
                    if res != "timeout":
                        break
                steps.append({"size": cand, "result": res, "next_hop_mtu": nh, "from": frm})
                if res == "ok":
                    lo_ok = cand
                    if cand == hi:
                        break
                elif res == "frag" and nh and nh < cand:
                    frag_from = frm
                    hi = nh
                else:
                    if res == "timeout":
                        black_hole = True
                    hi = cand - 1
                cand = hi if res == "frag" else (lo_ok + hi + 1) // 2
                if cand <= lo_ok:
                    break
            path_mtu = lo_ok
        else:
            path_mtu = None
        sock.close()
        row = {"host": h, "ip": ip, "interface_mtu": iface_mtu, "path_mtu": path_mtu,
               "frag_needed_from": frag_from, "steps": steps, "reachable": reachable,
               "black_hole_suspected": bool(black_hole and not frag_from and path_mtu and path_mtu < iface_mtu)}
        if not reachable:
            row.update(status="fail", error="no ICMP echo reply - host unreachable or ICMP filtered")
        elif path_mtu < 1500 and path_mtu < iface_mtu:
            row["status"] = "warn"
            row["hint"] = ("Path MTU %d is below 1500 - typical of tunnels/VPN/PPPoE. Ensure TCP MSS "
                           "clamping (MSS %d) on the tunnel edge%s." % (
                               path_mtu, path_mtu - 40,
                               "; no ICMP fragmentation-needed was received - PMTUD black hole likely"
                               if row["black_hole_suspected"] else ""))
        else:
            row["status"] = "pass"
        rows.append(row)
        job.log("%s: interface MTU %s, path MTU %s %s" % (h, iface_mtu, path_mtu,
                                                         "(reported by %s)" % frag_from if frag_from else ""))
        if row["status"] == "fail" or (row["status"] == "warn" and worst == "pass"):
            worst = row["status"]
    return worst, {"hosts": len(rows),
                   "min_path_mtu": min([r["path_mtu"] for r in rows if r.get("path_mtu")], default=None),
                   "black_holes": len([r for r in rows if r.get("black_hole_suspected")])}, {"rows": rows}


SERVICE_TESTS = {"dns": test_dns, "ntp": test_ntp, "icmp": test_icmp, "radius": test_radius,
                 "print": test_print, "ad": test_ad, "ports": test_ports, "http": test_http,
                 "mtu": test_mtu}
