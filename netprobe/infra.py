# Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved.
# Proprietary and confidential. Unauthorized copying, distribution or use is prohibited.
"""Infrastructure services: DHCP, Syslog, SNMP, TACACS+ and SIP / RTP.

Each protocol has a client test (Service tests page) and the matching server behaviour used by
the service simulator, so the same test works against a simulated far end or the real servers.
Standard library only.
"""
import fcntl
import hashlib
import ipaddress
import os
import random
import re
import select
import socket
import ssl
import struct
import time

from . import __version__
from .perf import IP_RECVTOS, recv_tos, set_tos
from .services import _stats, mos

IFACE_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,15}$")
SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
DSCP_NAMES = {0: "CS0", 8: "CS1", 10: "AF11", 12: "AF12", 14: "AF13", 16: "CS2", 18: "AF21", 20: "AF22",
              22: "AF23", 24: "CS3", 26: "AF31", 28: "AF32", 30: "AF33", 32: "CS4", 34: "AF41",
              36: "AF42", 38: "AF43", 40: "CS5", 46: "EF", 48: "CS6", 56: "CS7"}


def _hosts(spec):
    return [x for x in re.split(r"[\s,]+", str(spec or "")) if x]


def _worse(a, b):
    order = {"pass": 0, "warn": 1, "fail": 2}
    return a if order[a] >= order[b] else b


def _bool(v):
    return v in (True, 1, "1", "true", "on", "yes")


def _dscp_name(d):
    return "%s (%d)" % (DSCP_NAMES.get(d, "DSCP"), d) if d is not None else "unknown"


def local_ip(dst):
    """This probe's address as seen from dst (the source address we would route back with)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((dst, 9))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def iface_ip(name):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            raw = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", name[:15].encode()))  # SIOCGIFADDR
        except OSError:
            raise ValueError("interface %s has no IPv4 address" % name) from None
        return socket.inet_ntoa(raw[20:24])


def _recvn(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed")
        buf += chunk
    return buf


def _icmp_refused(sock, wait=0.6):
    """After sending on a connected UDP socket: True if an ICMP port-unreachable came back."""
    sock.settimeout(wait)
    try:
        sock.recv(4096)
    except ConnectionRefusedError:
        return True
    except (socket.timeout, OSError):
        pass
    return False


# ============================================================================ DHCP
DHCP_MAGIC = b"c\x82Sc"
DHCP_TYPES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE",
              8: "INFORM"}
DHCP_OPT_NAMES = {1: "Subnet mask", 3: "Router", 6: "DNS servers", 12: "Host name", 15: "Domain name",
                  28: "Broadcast address", 42: "NTP servers", 43: "Vendor specific (43)", 51: "Lease time",
                  54: "Server identifier", 56: "Message", 58: "Renewal time (T1)", 59: "Rebinding time (T2)",
                  60: "Vendor class", 66: "TFTP server name (66)", 67: "Boot file (67)",
                  82: "Relay agent information (82)", 119: "Domain search", 150: "TFTP servers (150)",
                  252: "WPAD URL"}
DHCP_IP_OPTS = {1, 3, 6, 28, 42, 54, 150}


def dhcp_packet(op, mtype, xid, chaddr, ciaddr="0.0.0.0", yiaddr="0.0.0.0", siaddr="0.0.0.0",
                giaddr="0.0.0.0", flags=0, hops=0, options=()):
    hdr = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", op, 1, 6, hops, xid, 0, flags,
                      *(socket.inet_aton(a) for a in (ciaddr, yiaddr, siaddr, giaddr)),
                      chaddr.ljust(16, b"\0"), b"", b"")
    opts = bytes([53, 1, mtype])
    for code, val in options:
        for i in range(0, max(len(val), 1), 255):  # long options are split (RFC 3396)
            chunk = val[i:i + 255]
            opts += bytes([code, len(chunk)]) + chunk
    return (hdr + DHCP_MAGIC + opts + b"\xff").ljust(300, b"\0")


def dhcp_parse(b):
    if len(b) < 240 or b[236:240] != DHCP_MAGIC:
        raise ValueError("not a DHCP packet")
    op, _ht, hlen, hops, xid, _secs, flags = struct.unpack("!BBBBIHH", b[:12])
    ci, yi, si, gi = (socket.inet_ntoa(b[12 + 4 * i:16 + 4 * i]) for i in range(4))
    opts, i = {}, 240
    while i + 1 < len(b) and b[i] != 255:
        if b[i] == 0:
            i += 1
            continue
        n = b[i + 1]
        opts[b[i]] = opts.get(b[i], b"") + b[i + 2:i + 2 + n]
        i += 2 + n
    return {"op": op, "hops": hops, "xid": xid, "flags": flags, "ciaddr": ci, "yiaddr": yi,
            "siaddr": si, "giaddr": gi, "chaddr": b[28:28 + min(hlen, 16)],
            "type": opts[53][0] if opts.get(53) else 0, "opts": opts}


def _mac(b):
    return ":".join("%02x" % x for x in b)


def _dur(s):
    h, m = s // 3600, s % 3600 // 60
    return "%dh%02dm" % (h, m) if h else "%dm%02ds" % (m, s % 60)


def _opt43(v):
    # Cisco lightweight APs: sub-option 0xf1 = list of WLC management addresses
    if len(v) >= 6 and v[0] == 0xF1 and v[1] == len(v) - 2 and v[1] % 4 == 0:
        return "Cisco WLC list: " + ", ".join(socket.inet_ntoa(v[i:i + 4]) for i in range(2, len(v), 4))
    txt = v.decode("latin-1")
    return txt if txt.isprintable() else "hex " + v.hex()


def dhcp_options(opts):
    out = []
    for code in sorted(opts):
        if code == 53:
            continue
        v = opts[code]
        if code in DHCP_IP_OPTS and v and len(v) % 4 == 0:
            txt = ", ".join(socket.inet_ntoa(v[i:i + 4]) for i in range(0, len(v), 4))
        elif code in (51, 58, 59) and len(v) == 4:
            n = struct.unpack("!I", v)[0]
            txt = "%d s (%s)" % (n, _dur(n))
        elif code == 43:
            txt = _opt43(v)
        elif code in (12, 15, 56, 60, 66, 67, 252):
            txt = v.decode("latin-1").rstrip("\0")
        else:
            txt = "hex " + v.hex()
        out.append({"code": code, "name": DHCP_OPT_NAMES.get(code, "Option %d" % code), "value": txt})
    return out


def _parse_mac(s):
    h = re.sub(r"[^0-9a-fA-F]", "", s or "")
    if len(h) != 12:
        raise ValueError("invalid MAC address: %s" % s)
    return bytes.fromhex(h)


def _dhcp_wait(sock, xid, types, timeout, many=False):
    got, end = [], time.time() + timeout
    while time.time() < end:
        r, _, _ = select.select([sock], [], [], max(0, end - time.time()))
        if not r:
            break
        try:
            data, peer = sock.recvfrom(4096)
        except OSError:
            continue
        try:
            p = dhcp_parse(data)
        except ValueError:
            continue
        if p["op"] != 2 or p["xid"] != xid or p["type"] not in types:
            continue
        p["from"], p["t"] = peer[0], time.time()
        got.append(p)
        if not many:
            break
    return got


def _dhcp_one(job, server, mode, interface, chaddr, full, timeout, want):
    row = {"server": server or "broadcast on %s" % interface, "mode": mode, "mac": _mac(chaddr)}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        try:
            if mode == "broadcast":
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, interface.encode())
                s.bind(("0.0.0.0", 68))
                dest, giaddr, flags, hops = ("255.255.255.255", 67), "0.0.0.0", 0x8000, 0
            else:
                ip = socket.gethostbyname(server)
                giaddr = local_ip(ip)
                s.bind((giaddr, 67))
                dest, flags, hops = (ip, 67), 0, 1
                row["relay_address"] = giaddr
        except PermissionError:
            raise ValueError("DHCP tests need root (ports 67/68)") from None
        except OSError as e:
            if e.errno == 98:
                raise ValueError("UDP port %d is busy on this probe: stop the local DHCP service or the "
                                 "simulator's DHCP before testing" % (68 if mode == "broadcast" else 67)) from None
            raise
        xid = random.getrandbits(32)
        prl = bytes([1, 3, 6, 15, 28, 42, 43, 51, 54, 58, 59, 66, 67, 119, 150, 252])
        base = [(55, prl), (61, b"\x01" + chaddr), (12, b"netprobe-test"), (60, b"AST-IP NetProbe")]
        job.log("DHCP DISCOVER %s mac %s" % ("via relay address %s to %s" % (giaddr, dest[0])
                                               if mode != "broadcast" else "broadcast on " + interface, row["mac"]))
        t0 = time.time()
        s.sendto(dhcp_packet(1, 1, xid, chaddr, giaddr=giaddr, flags=flags, hops=hops, options=base), dest)
        offers = _dhcp_wait(s, xid, {2}, timeout, many=(mode == "broadcast"))
        if not offers:
            row.update(status="fail", result="no OFFER")
            row["hint"] = ("No OFFER from %s. Check that the server has a scope for this probe's subnet "
                           "(relay address %s), accepts relayed requests from this address, and that UDP 67 "
                           "is permitted in both directions." % (server, giaddr) if mode != "broadcast" else
                           "No OFFER on %s. Check the DHCP relay (ip helper-address) on this VLAN's gateway, "
                           "the scope for the VLAN, and DHCP snooping (trusted uplink ports)." % interface)
            return row
        o = offers[0]
        sid = o["opts"].get(54, b"")
        row.update(offer_ms=round((o["t"] - t0) * 1000, 2), offered_ip=o["yiaddr"],
                   server_id=socket.inet_ntoa(sid) if len(sid) == 4 else o["from"],
                   options=dhcp_options(o["opts"]), result="OFFER",
                   offers=[{"server_id": socket.inet_ntoa(x["opts"][54]) if len(x["opts"].get(54, b"")) == 4
                            else x["from"], "ip": x["yiaddr"], "from": x["from"]} for x in offers])
        job.log("OFFER %s from %s in %.1f ms" % (o["yiaddr"], row["server_id"], row["offer_ms"]))
        row["status"] = "pass"
        if full:
            req = base + [(50, socket.inet_aton(o["yiaddr"]))] + ([(54, sid)] if sid else [])
            t1 = time.time()
            s.sendto(dhcp_packet(1, 3, xid, chaddr, giaddr=giaddr, flags=flags, hops=hops, options=req), dest)
            acks = _dhcp_wait(s, xid, {5, 6}, timeout)
            if not acks:
                row.update(status="fail", result="OFFER, no ACK",
                           hint="The server offered an address but did not acknowledge the REQUEST.")
            elif acks[0]["type"] == 6:
                row.update(status="fail", result="NAK",
                           hint="The server refused the REQUEST: %s" % acks[0]["opts"].get(56, b"").decode(
                               "latin-1"))
            else:
                a = acks[0]
                row.update(result="ACK", ack_ms=round((a["t"] - t1) * 1000, 2), leased_ip=a["yiaddr"],
                           options=dhcp_options(a["opts"]))
                job.log("ACK %s in %.1f ms" % (a["yiaddr"], row["ack_ms"]))
                rel = dhcp_packet(1, 7, random.getrandbits(32), chaddr, ciaddr=a["yiaddr"], giaddr=giaddr,
                                  hops=hops, options=[(54, sid)] if sid else [])
                try:
                    s.sendto(rel, dest if mode != "broadcast" else (row["server_id"], 67))
                    row["released"] = True
                except OSError:
                    row["released"] = False
        got = {o["code"] for o in row["options"]}
        missing = [c for c in want if c not in got]
        if missing:
            row["missing_options"] = missing
            row["status"] = _worse(row["status"], "warn")
            row["hint"] = "Expected option(s) missing from the reply: %s." % ", ".join(
                "%d (%s)" % (c, DHCP_OPT_NAMES.get(c, "?")) for c in missing)
        if len({x["server_id"] for x in row["offers"]}) > 1:
            row["status"] = _worse(row["status"], "warn")
            row["hint"] = ((row.get("hint", "") + " ").lstrip() +
                           "%d DHCP servers answered (%s). Unless that is intended (failover or split scopes), "
                           "one of them may be a rogue server." % (
                               len({x["server_id"] for x in row["offers"]}),
                               ", ".join(sorted({x["server_id"] for x in row["offers"]}))))
        return row
    finally:
        s.close()


def test_dhcp(job, servers="", mode="relay", interface="", mac="", full=False, timeout=4,
              expect_options="", **_):
    """relay: act as a DHCP relay agent and ask the server(s) directly (works across routed networks).
    broadcast: act as a client on a local interface (tests the VLAN's ip helper / relay path)."""
    timeout = max(1.0, min(float(timeout or 4), 15.0))
    chaddr = _parse_mac(mac) if mac else bytes([0x02, 0x4E, 0x50]) + os.urandom(3)  # locally administered
    want = [int(x) for x in re.split(r"[\s,]+", str(expect_options or "")) if x.isdigit()]
    if mode == "broadcast":
        if not interface or not IFACE_RE.match(interface):
            raise ValueError("choose the interface to broadcast the DHCP DISCOVER on")
        targets = [None]
    else:
        targets = _hosts(servers)
        if not targets:
            raise ValueError("enter the DHCP server address(es)")
    rows, worst = [], "pass"
    for server in targets:
        row = _dhcp_one(job, server, mode, interface, chaddr, _bool(full), timeout, want)
        rows.append(row)
        worst = _worse(worst, row["status"])
    return worst, {"servers": len(rows), "answered": len([r for r in rows if r.get("offered_ip")]),
                   "offer_ms": _stats([r.get("offer_ms") for r in rows])["avg"],
                   "results": {r["server"]: r["result"] for r in rows}}, {"rows": rows}


class DhcpSim:
    """Answers DHCP. By default only relayed requests (giaddr set) are answered, so the simulator never
    hands out addresses to clients on its own segment; local answering needs an explicit interface."""

    def __init__(self, domain, pool="", mask="", router="", dns="", option150="", option43="", lease=600,
                 interface=""):
        self.domain, self.iface, self.lease = domain, interface, int(lease or 600)
        self.pool = None
        if pool:
            a, _, b = pool.partition("-")
            lo, hi = int(ipaddress.IPv4Address(a.strip())), int(ipaddress.IPv4Address(b.strip() or a.strip()))
            if hi < lo or hi - lo > 4096:
                raise ValueError("DHCP pool must be start-end with at most 4096 addresses")
            self.pool = (lo, hi)
        if interface and not self.pool:
            raise ValueError("answering DHCP on a local interface needs an address pool")
        self.mask = mask or "255.255.255.0"
        self.router, self.dns = router, [x for x in _hosts(dns)]
        for v in [self.mask, router, *self.dns, *_hosts(option150)]:
            if v:
                ipaddress.IPv4Address(v)
        self.opt150 = b"".join(socket.inet_aton(x) for x in _hosts(option150))
        self.opt43 = b""
        if option43:
            if option43.lower().startswith("0x"):
                self.opt43 = bytes.fromhex(option43[2:])
            else:
                wlcs = _hosts(option43)
                for w in wlcs:
                    ipaddress.IPv4Address(w)
                self.opt43 = bytes([0xF1, 4 * len(wlcs)]) + b"".join(socket.inet_aton(w) for w in wlcs)
        self.leases = {}  # mac -> [ip int, expiry]

    def status(self):
        now = time.time()
        return {"mode": "local on " + self.iface if self.iface else "relayed requests only",
                "leases": [{"mac": m, "ip": str(ipaddress.IPv4Address(v[0])), "expires_in": int(v[1] - now)}
                           for m, v in self.leases.items() if v[1] > now][:100]}

    def _alloc(self, mac, lo, hi, requested=None):
        now = time.time()
        cur = self.leases.get(mac)
        if cur and lo <= cur[0] <= hi:
            return cur[0]
        used = {v[0] for m, v in self.leases.items() if v[1] > now and m != mac}
        if requested and lo <= requested <= hi and requested not in used:
            return requested
        return next((ip for ip in range(lo, hi + 1) if ip not in used), None)

    def handle(self, data, peer):
        p = dhcp_parse(data)
        if p["op"] != 1:
            return None, None
        mt, mac, gi = p["type"], _mac(p["chaddr"]), p["giaddr"]
        name, relayed = DHCP_TYPES.get(mt, "type %d" % mt), gi != "0.0.0.0"
        if not relayed and not self.iface:
            return None, "%s from %s ignored: not relayed (local answering is off)" % (name, mac)
        sid = local_ip(gi) if relayed else iface_ip(self.iface)
        if self.pool:
            (lo, hi), router = self.pool, self.router or (gi if relayed else "")
        else:  # derive a pool from the relay's subnet: .200-.249 of its /24
            base = int(ipaddress.ip_network(gi + "/24", strict=False).network_address)
            (lo, hi), router = (base + 200, base + 249), self.router or gi
        via = "via relay %s" % gi if relayed else "on %s" % self.iface
        opt = p["opts"]
        if relayed:
            dest = (gi, 67)
        elif p["ciaddr"] != "0.0.0.0" and not p["flags"] & 0x8000:
            dest = (p["ciaddr"], 68)
        else:
            dest = ("255.255.255.255", 68)
        req_ip = int(ipaddress.IPv4Address(socket.inet_ntoa(opt[50]))) if len(opt.get(50, b"")) == 4 else None
        if mt == 1:
            ip = self._alloc(mac, lo, hi, req_ip)
            if ip is None:
                return None, "DISCOVER from %s %s: pool exhausted" % (mac, via)
            self.leases[mac] = [ip, time.time() + 60]
            return self._reply(p, 2, ip, sid, router, dest), "DISCOVER from %s %s -> OFFER %s" % (
                mac, via, ipaddress.IPv4Address(ip))
        if mt == 3:
            want_sid = socket.inet_ntoa(opt[54]) if len(opt.get(54, b"")) == 4 else None
            if want_sid and want_sid != sid:
                self.leases.pop(mac, None)
                return None, "REQUEST from %s for another server (%s)" % (mac, want_sid)
            req = req_ip or (int(ipaddress.IPv4Address(p["ciaddr"])) if p["ciaddr"] != "0.0.0.0" else None)
            ip = self._alloc(mac, lo, hi, req)
            if req and ip == req:
                self.leases[mac] = [ip, time.time() + self.lease]
                return self._reply(p, 5, ip, sid, router, dest), "REQUEST from %s %s -> ACK %s" % (
                    mac, via, ipaddress.IPv4Address(ip))
            return self._reply(p, 6, None, sid, router, dest), "REQUEST from %s %s -> NAK" % (mac, via)
        if mt == 8:
            return self._reply(p, 5, None, sid, router, dest), "INFORM from %s %s -> ACK" % (p["ciaddr"], via)
        if mt == 7:
            self.leases.pop(mac, None)
            return None, "RELEASE from %s (%s)" % (mac, p["ciaddr"])
        return None, "%s from %s %s" % (name, mac, via)

    def _reply(self, p, mtype, ip, sid, router, dest):
        o = [(54, socket.inet_aton(sid))]
        if mtype == 6:
            o.append((56, b"requested address not available"))
        else:
            if mtype != 5 or ip is not None:
                o += [(51, struct.pack("!I", self.lease)), (58, struct.pack("!I", self.lease // 2)),
                      (59, struct.pack("!I", self.lease * 7 // 8))]
            o.append((1, socket.inet_aton(self.mask)))
            if router:
                o.append((3, socket.inet_aton(router)))
            o.append((6, b"".join(socket.inet_aton(x) for x in (self.dns or [sid]))))
            o.append((15, self.domain.encode()))
            if self.opt150:
                o.append((150, self.opt150))
            if self.opt43:
                o.append((43, self.opt43))
        if 82 in p["opts"]:  # relay agent information must be echoed (RFC 3046)
            o.append((82, p["opts"][82]))
        pkt = dhcp_packet(2, mtype, p["xid"], p["chaddr"], ciaddr=p["ciaddr"] if mtype == 5 and ip is None else
                          "0.0.0.0", yiaddr=str(ipaddress.IPv4Address(ip)) if ip else "0.0.0.0",
                          siaddr=socket.inet_ntoa(self.opt150[:4]) if self.opt150 else "0.0.0.0",
                          giaddr=p["giaddr"], flags=p["flags"], options=o)
        return {"data": pkt, "to": dest}


# ============================================================================ Syslog
SYSLOG_FAC = ["kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv",
              "ftp", "ntp", "audit", "alert", "clock"] + ["local%d" % i for i in range(8)]
SYSLOG_SEV = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]


def syslog_parse(raw):
    t = raw.decode("utf-8", "replace").strip("\x00\r\n ").lstrip("\ufeff")
    m = re.match(r"<(\d{1,3})>(.*)", t, re.S)
    if not m:
        return {"facility": "?", "severity": "?", "host": "", "text": t[:300], "format": "unformatted"}
    pri, rest = int(m.group(1)), m.group(2)
    fac, sev = pri >> 3, pri & 7
    out = {"facility": SYSLOG_FAC[fac] if fac < len(SYSLOG_FAC) else str(fac), "severity": SYSLOG_SEV[sev]}
    m5 = re.match(r"1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|\[.*?\]) ?(.*)", rest, re.S)
    m3 = re.match(r"([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) (.*)", rest, re.S)
    if m5:
        out.update(host=m5.group(2), text=m5.group(7), format="RFC 5424")
    elif m3:
        out.update(host=m3.group(2), text=m3.group(3), format="RFC 3164")
    else:
        out.update(host="", text=rest, format="no header")
    out["text"] = out["text"].strip()[:300]
    return out


def syslog_detail(d):
    return "%s.%s %s%s" % (d["facility"], d["severity"], d["host"] + ": " if d["host"] else "", d["text"][:160])


def test_syslog(job, servers="", transport="udp", port=0, facility="local0", severity="info", fmt="rfc5424",
                message="", count=1, dscp=0, verify_tls=False, **_):
    if transport not in ("udp", "tcp", "tls"):
        raise ValueError("transport must be udp, tcp or tls")
    port = int(port or (6514 if transport == "tls" else 514))
    if facility not in SYSLOG_FAC or severity not in SYSLOG_SEV:
        raise ValueError("unknown facility or severity")
    count, dscp = max(1, min(int(count or 1), 100)), int(dscp or 0)
    pri = SYSLOG_FAC.index(facility) * 8 + SYSLOG_SEV.index(severity)
    token = "NP-" + os.urandom(4).hex()
    host = socket.gethostname()
    text = (message or "AST-IP NetProbe syslog test").replace("\n", " ")[:400]

    def build(i):
        body = "%s [%s #%d]" % (text, token, i + 1)
        if fmt == "rfc3164":
            lt = time.localtime()
            return "<%d>%s %2d %s %s netprobe: %s" % (pri, time.strftime("%b", lt), lt.tm_mday,
                                                     time.strftime("%H:%M:%S", lt), host, body)
        ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".%03dZ" % (int(time.time() * 1000) % 1000)
        return "<%d>1 %s %s netprobe %d NETPROBE - %s" % (pri, ts, host, os.getpid(), body)

    rows, worst = [], "pass"
    for server in _hosts(servers):
        row = {"server": server, "transport": transport, "port": port, "token": token, "sent": 0}
        try:
            ip = socket.gethostbyname(server)
            if transport == "udp":
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    set_tos(s, dscp)
                    s.connect((ip, port))
                    for i in range(count):
                        s.send(build(i).encode())
                        row["sent"] += 1
                    refused = _icmp_refused(s)
                if refused:
                    row.update(status="fail", result="port unreachable",
                               hint="The server answered ICMP port unreachable: nothing listens on udp/%d." % port)
                else:
                    row.update(status="pass", result="sent",
                               note="UDP syslog is not acknowledged: look for the token in the collector "
                                    "(or the simulator's request log).")
            else:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                set_tos(s, dscp)
                s.settimeout(5)
                t0 = time.time()
                s.connect((ip, port))
                row["connect_ms"] = round((time.time() - t0) * 1000, 2)
                if transport == "tls":
                    ctx = ssl.create_default_context()
                    if not _bool(verify_tls):
                        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                    s = ctx.wrap_socket(s, server_hostname=server)
                    row["tls"] = "%s %s" % (s.version(), s.cipher()[0])
                with s:
                    for i in range(count):
                        m = build(i).encode()
                        s.sendall(b"%d %s" % (len(m), m) if transport == "tls" else m + b"\n")
                        row["sent"] += 1
                row.update(status="pass", result="delivered",
                           note="Delivered over %s: look for the token in the collector." % transport.upper())
        except ssl.SSLError as e:
            row.update(status="fail", result="TLS error", error=str(e.reason or e))
        except ConnectionRefusedError:
            row.update(status="fail", result="refused", hint="Connection refused: nothing listens on tcp/%d." % port)
        except (OSError, socket.timeout) as e:
            row.update(status="fail", result="error", error=str(e) or type(e).__name__)
        job.log("%s: %s %d message(s) over %s/%d" % (server, row["result"], row["sent"], transport, port))
        rows.append(row)
        worst = _worse(worst, row["status"])
    if not rows:
        raise ValueError("enter the syslog collector address(es)")
    return worst, {"servers": len(rows), "transport": transport, "token": token,
                   "results": {r["server"]: r["result"] for r in rows}}, {"rows": rows}


# ============================================================================ SNMP (BER)
def _blen(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, content):
    return bytes([tag]) + _blen(len(content)) + content


def _bint(v, tag=0x02):
    return _tlv(tag, int(v).to_bytes(max(1, (int(v).bit_length() + 8) // 8), "big", signed=True))


def _buint(v, tag):
    b = int(v).to_bytes(max(1, (int(v).bit_length() + 7) // 8), "big")
    return _tlv(tag, b"\0" + b if b[0] & 0x80 else b)


def _boid(oid):
    p = [int(x) for x in oid.strip(".").split(".")]
    if len(p) < 2 or p[0] > 2:
        raise ValueError("invalid OID %s" % oid)
    out = bytearray([40 * p[0] + p[1]])
    for n in p[2:]:
        enc = [n & 0x7F]
        n >>= 7
        while n:
            enc.append(0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(reversed(enc))
    return _tlv(0x06, bytes(out))


def _doid(b):
    if not b:
        return ""
    p, n = [min(b[0] // 40, 2), b[0] - 40 * min(b[0] // 40, 2)], 0
    for x in b[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            p.append(n)
            n = 0
    return ".".join(map(str, p))


def _read(buf, off=0):
    try:
        tag, ln = buf[off], buf[off + 1]
        off += 2
        if ln & 0x80:
            k = ln & 0x7F
            ln = int.from_bytes(buf[off:off + k], "big")
            off += k
        if off + ln > len(buf):
            raise ValueError("truncated BER")
        return tag, buf[off:off + ln], off + ln
    except IndexError:
        raise ValueError("truncated BER") from None


def _items(content):
    out, off = [], 0
    while off < len(content):
        tag, val, off = _read(content, off)
        out.append((tag, val))
    return out


def _int(v):
    return int.from_bytes(v, "big", signed=True) if v else 0


OID_RE = re.compile(r"^\.?[0-2](\.\d{1,10}){1,127}$")
SNMP_TYPES = {0x02: "INTEGER", 0x04: "STRING", 0x05: "NULL", 0x06: "OID", 0x40: "IpAddress", 0x41: "Counter32",
              0x42: "Gauge32", 0x43: "Timeticks", 0x46: "Counter64", 0x80: "noSuchObject",
              0x81: "noSuchInstance", 0x82: "endOfMibView"}
SNMP_PDUS = {0xA0: "GET", 0xA1: "GETNEXT", 0xA2: "RESPONSE", 0xA3: "SET", 0xA4: "TRAP-v1", 0xA5: "GETBULK",
             0xA6: "INFORM", 0xA7: "TRAP", 0xA8: "REPORT"}
SNMP_ERRORS = {1: "tooBig", 2: "noSuchName", 3: "badValue", 4: "readOnly", 5: "genErr", 6: "noAccess",
               16: "authorizationError", 17: "notWritable"}
OID_NAMES = {"1.3.6.1.2.1.1.1": "sysDescr", "1.3.6.1.2.1.1.2": "sysObjectID", "1.3.6.1.2.1.1.3": "sysUpTime",
             "1.3.6.1.2.1.1.4": "sysContact", "1.3.6.1.2.1.1.5": "sysName", "1.3.6.1.2.1.1.6": "sysLocation",
             "1.3.6.1.2.1.1.7": "sysServices", "1.3.6.1.2.1.2.1": "ifNumber",
             "1.3.6.1.2.1.2.2.1.1": "ifIndex", "1.3.6.1.2.1.2.2.1.2": "ifDescr", "1.3.6.1.2.1.2.2.1.3": "ifType",
             "1.3.6.1.2.1.2.2.1.5": "ifSpeed", "1.3.6.1.2.1.2.2.1.7": "ifAdminStatus",
             "1.3.6.1.2.1.2.2.1.8": "ifOperStatus", "1.3.6.1.2.1.2.2.1.10": "ifInOctets",
             "1.3.6.1.2.1.2.2.1.16": "ifOutOctets", "1.3.6.1.6.3.1.1.4.1": "snmpTrapOID",
             "1.3.6.1.6.3.15.1.1.4": "usmStatsUnknownEngineIDs",
             "1.3.6.1.6.3.15.1.1.3": "usmStatsUnknownUserNames",
             "1.3.6.1.6.3.1.1.5.1": "coldStart", "1.3.6.1.6.3.1.1.5.2": "warmStart",
             "1.3.6.1.6.3.1.1.5.3": "linkDown", "1.3.6.1.6.3.1.1.5.4": "linkUp",
             "1.3.6.1.6.3.1.1.5.5": "authenticationFailure",
             "1.3.6.1.4.1.8072.2.3.0.1": "netSnmpExampleHeartbeatNotification",
             "1.3.6.1.4.1.8072.2.3.2.1": "netSnmpExampleHeartbeatName"}
ENTERPRISES = {9: "Cisco", 11: "HP", 43: "3Com", 311: "Microsoft", 318: "APC", 674: "Dell", 1916: "Extreme",
               2011: "Huawei", 2620: "Check Point", 2636: "Juniper", 3375: "F5", 4526: "Netgear",
               6876: "VMware", 8072: "Net-SNMP", 12356: "Fortinet", 14179: "Cisco WLC", 14988: "MikroTik",
               25461: "Palo Alto Networks", 25506: "H3C / HPE", 30065: "Arista"}
SYSTEM_OIDS = ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.4.0",
               "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.6.0"]
TRAP_OID, HEARTBEAT, HEARTBEAT_NAME = ("1.3.6.1.6.3.1.1.4.1.0", "1.3.6.1.4.1.8072.2.3.0.1",
                                       "1.3.6.1.4.1.8072.2.3.2.1.0")


def oid_name(oid):
    parts = oid.split(".")
    for i in range(len(parts), 6, -1):
        base = ".".join(parts[:i])
        if base in OID_NAMES:
            rest = ".".join(parts[i:])
            return OID_NAMES[base] + ("." + rest if rest else "")
    return oid


def snmp_value(tag, v):
    if tag == 0x02:
        return _int(v)
    if tag == 0x04:
        try:
            t = v.decode("utf-8")
            if t.isprintable():
                return t
        except UnicodeDecodeError:
            pass
        return "0x" + v.hex()
    if tag == 0x06:
        return _doid(v)
    if tag == 0x40 and len(v) == 4:
        return socket.inet_ntoa(v)
    if tag in (0x41, 0x42, 0x46):
        return int.from_bytes(v, "big")
    if tag == 0x43:
        n = int.from_bytes(v, "big")
        return "%d (%s)" % (n, _uptime(n / 100))
    return SNMP_TYPES.get(tag) if tag >= 0x80 else ("0x" + v.hex() if v else None)


def _uptime(sec):
    sec = int(sec)
    d, h, m = sec // 86400, sec % 86400 // 3600, sec % 3600 // 60
    return ("%dd " % d if d else "") + "%d:%02d:%02d" % (h, m, sec % 60)


def snmp_msg(version, community, pdu_tag, reqid, varbinds, err=0, idx=0):
    vbs = b"".join(_tlv(0x30, _boid(o) + val) for o, val in varbinds)
    pdu = _tlv(pdu_tag, _bint(reqid) + _bint(err) + _bint(idx) + _tlv(0x30, vbs))
    return _tlv(0x30, _bint(version) + _tlv(0x04, community) + pdu)


def snmp_v3_msg(msgid, flags, engine_id, boots, etime, user, pdu_tag, reqid, varbinds):
    glob = _tlv(0x30, _bint(msgid) + _bint(65507) + _tlv(0x04, bytes([flags])) + _bint(3))
    usm = _tlv(0x30, _tlv(0x04, engine_id) + _bint(boots) + _bint(etime) + _tlv(0x04, user) +
               _tlv(0x04, b"") + _tlv(0x04, b""))
    vbs = b"".join(_tlv(0x30, _boid(o) + val) for o, val in varbinds)
    pdu = _tlv(pdu_tag, _bint(reqid) + _bint(0) + _bint(0) + _tlv(0x30, vbs))
    scoped = _tlv(0x30, _tlv(0x04, engine_id) + _tlv(0x04, b"") + pdu)
    return _tlv(0x30, _bint(3) + glob + _tlv(0x04, usm) + scoped)


def _pdu(tag, body):
    p = _items(body)
    out = {"pdu": tag}
    if tag == 0xA4:  # SNMPv1 trap
        out.update(enterprise=_doid(p[0][1]), generic=_int(p[2][1]), specific=_int(p[3][1]), vbs=p[5][1])
    else:
        out.update(reqid=_int(p[0][1]), err=_int(p[1][1]), idx=_int(p[2][1]), vbs=p[3][1])
    out["varbinds"] = []
    for _t, vb in _items(out.pop("vbs")):
        (_ot, ov), (vt, vv) = _items(vb)[:2]
        out["varbinds"].append((_doid(ov), vt, vv))
    return out


def snmp_parse(data):
    tag, body, _ = _read(data, 0)
    if tag != 0x30:
        raise ValueError("not SNMP")
    it = _items(body)
    version = _int(it[0][1])
    if version == 3:
        glob = _items(it[1][1])
        usm = _items(_read(it[2][1], 0)[1])
        m = {"version": 3, "msgid": _int(glob[0][1]), "flags": glob[2][1][0] if glob[2][1] else 0,
             "engine_id": usm[0][1], "boots": _int(usm[1][1]), "time": _int(usm[2][1]),
             "user": usm[3][1], "pdu": None, "reqid": 0, "varbinds": []}
        if it[3][0] == 0x30:  # not encrypted
            sc = _items(it[3][1])
            m.update(_pdu(sc[2][0], sc[2][1]))
        return m
    if len(it) < 3:
        raise ValueError("not SNMP")
    m = {"version": version, "community": it[1][1]}
    m.update(_pdu(it[2][0], it[2][1]))
    return m


def engine_info(eid):
    out = {"engine_id": eid.hex()}
    if len(eid) >= 5 and eid[0] & 0x80:
        ent = int.from_bytes(eid[:4], "big") & 0x7FFFFFFF
        fmt, rest = eid[4], eid[5:]
        out["enterprise"] = "%s (%d)" % (ENTERPRISES.get(ent, "enterprise"), ent)
        if fmt == 1 and len(rest) == 4:
            out["engine_id_value"] = "IPv4 " + socket.inet_ntoa(rest)
        elif fmt == 3 and len(rest) == 6:
            out["engine_id_value"] = "MAC " + _mac(rest)
        elif fmt == 4:
            out["engine_id_value"] = "text " + rest.decode("latin-1")
    return out


def _vb_row(oid, tag, val):
    return {"oid": oid, "name": oid_name(oid), "type": SNMP_TYPES.get(tag, "0x%02x" % tag),
            "value": snmp_value(tag, val)}


def test_snmp(job, hosts="", mode="get", version="2c", community="", oids="", port=0, timeout=2, retries=1,
              dscp=0, **_):
    if mode not in ("get", "walk", "v3discovery", "trap", "inform"):
        raise ValueError("unknown SNMP test mode")
    if mode != "v3discovery" and not community:
        raise ValueError("enter the SNMP community")
    ver = 0 if str(version) == "1" else 1
    if ver == 0 and mode == "inform":
        raise ValueError("INFORM needs SNMP v2c")
    port = int(port or (162 if mode in ("trap", "inform") else 161))
    timeout, retries = max(0.5, min(float(timeout or 2), 10)), max(0, min(int(retries or 1), 5))
    olist = [o.strip(".") for o in _hosts(oids)]
    for o in olist:
        if not OID_RE.match(o):
            raise ValueError("invalid OID %s (use numeric OIDs, e.g. 1.3.6.1.2.1.1.5.0)" % o)
    comm = str(community).encode()
    rows, worst = [], "pass"
    for host in _hosts(hosts):
        row = {"host": host, "mode": mode, "version": "v1" if ver == 0 and mode != "v3discovery" else
               ("v3" if mode == "v3discovery" else "v2c"), "port": port}
        rtts = []
        try:
            ip = socket.gethostbyname(host)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            set_tos(s, int(dscp or 0))
            s.connect((ip, port))

            def rpc(pkt, match):
                for _a in range(retries + 1):
                    s.send(pkt)
                    t0, end = time.time(), time.time() + timeout
                    while time.time() < end:
                        s.settimeout(max(0.01, end - time.time()))
                        try:
                            data = s.recv(65535)
                        except socket.timeout:
                            break
                        try:
                            m = snmp_parse(data)
                        except (ValueError, IndexError):
                            continue
                        if match(m):
                            rtts.append((time.time() - t0) * 1000)
                            return m
                return None

            with s:
                if mode == "v3discovery":
                    reqid = random.getrandbits(30)
                    m = rpc(snmp_v3_msg(reqid, 0x04, b"", 0, 0, b"", 0xA0, reqid, []),
                            lambda m: m["version"] == 3 and m["msgid"] == reqid)
                    if not m:
                        raise TimeoutError("no reply")
                    row.update(engine_info(m["engine_id"]), engine_boots=m["boots"],
                               engine_uptime=_uptime(m["time"]),
                               varbinds=[_vb_row(*v) for v in m["varbinds"]], result="engine discovered")
                elif mode in ("get", "walk"):
                    if mode == "get":
                        reqid = random.getrandbits(30)
                        m = rpc(snmp_msg(ver, comm, 0xA0, reqid, [(o, b"\x05\x00") for o in (olist or SYSTEM_OIDS)]),
                                lambda m: m.get("reqid") == reqid)
                        if not m:
                            raise TimeoutError("no reply")
                        row["varbinds"] = [_vb_row(*v) for v in m["varbinds"]]
                        if m["err"]:
                            row["error_status"] = SNMP_ERRORS.get(m["err"], str(m["err"]))
                    else:
                        base = (olist or ["1.3.6.1.2.1.1"])[0]
                        cur, vbs = base, []
                        while len(vbs) < 500:
                            reqid = random.getrandbits(30)
                            m = rpc(snmp_msg(ver, comm, 0xA1, reqid, [(cur, b"\x05\x00")]),
                                    lambda m, r=reqid: m.get("reqid") == r)
                            if not m:
                                if not vbs:
                                    raise TimeoutError("no reply")
                                row["error"] = "agent stopped answering after %d values" % len(vbs)
                                break
                            if m["err"] or not m["varbinds"]:
                                break
                            oid, tag, val = m["varbinds"][0]
                            if tag == 0x82 or not (oid + ".").startswith(base + ".") or oid == cur:
                                break
                            vbs.append(_vb_row(oid, tag, val))
                            cur = oid
                        row["varbinds"] = vbs
                    row["result"] = "%d value(s)" % len(row["varbinds"])
                    sysname = next((v["value"] for v in row["varbinds"] if v["name"] == "sysName.0"), None)
                    if sysname:
                        row["sysname"] = sysname
                else:
                    up = int(time.monotonic() * 100) % 2 ** 32
                    vbs = [("1.3.6.1.2.1.1.3.0", _buint(up, 0x43)), (TRAP_OID, _boid(HEARTBEAT)),
                           (HEARTBEAT_NAME, _tlv(0x04, b"AST-IP NetProbe test notification"))]
                    reqid = random.getrandbits(30)
                    pdu = 0xA6 if mode == "inform" else 0xA7
                    if ver == 0:  # v1 trap: enterprise-specific heartbeat
                        body = (_boid("1.3.6.1.4.1.8072.2.3") + _tlv(0x40, socket.inet_aton(local_ip(ip))) +
                                _bint(6) + _bint(1) + _buint(up, 0x43) +
                                _tlv(0x30, _tlv(0x30, _boid(HEARTBEAT_NAME) + vbs[2][1])))
                        pkt = _tlv(0x30, _bint(0) + _tlv(0x04, comm) + _tlv(0xA4, body))
                    else:
                        pkt = snmp_msg(1, comm, pdu, reqid, vbs)
                    if mode == "inform":
                        m = rpc(pkt, lambda m: m.get("reqid") == reqid and m.get("pdu") == 0xA2)
                        if not m:
                            raise TimeoutError("no acknowledgement")
                        row["result"] = "INFORM acknowledged"
                    else:
                        s.send(pkt)
                        if _icmp_refused(s):
                            raise ConnectionRefusedError()
                        row["result"] = "trap sent"
                        row["note"] = ("Traps are not acknowledged: check the trap receiver. Use INFORM for "
                                       "confirmed delivery.")
            row["status"] = "warn" if row.get("error_status") else "pass"
            if rtts:
                row["ms"] = round(min(rtts), 2)
        except ConnectionRefusedError:
            row.update(status="fail", result="port unreachable",
                       hint="ICMP port unreachable: nothing listens on udp/%d at %s." % (port, host))
        except TimeoutError as e:
            row.update(status="fail", result=str(e))
            row["hint"] = {
                "v3discovery": "No reply to SNMPv3 discovery: SNMP is off, filtered (UDP %d), or the agent only "
                               "allows certain managers." % port,
                "inform": "No acknowledgement: the trap receiver is not listening, filters this probe, or "
                          "the community does not match.",
            }.get(mode, "No reply. SNMP agents stay silent when the community is wrong, so check: the community, "
                        "the agent's access list (e.g. snmp-server community <name> RO <acl>), and that UDP %d "
                        "is permitted. 'v3 discovery' needs no credentials and proves the agent is reachable."
                        % port)
        except (OSError, ValueError) as e:
            row.update(status="fail", result="error", error=str(e) or type(e).__name__)
        job.log("%s: %s %s" % (host, row["result"], "%.1f ms" % row["ms"] if row.get("ms") else ""))
        rows.append(row)
        worst = _worse(worst, row["status"])
    if not rows:
        raise ValueError("enter the SNMP host(s)")
    return worst, {"hosts": len(rows), "mode": mode, "answered": len([r for r in rows if r["status"] != "fail"]),
                   "avg_ms": _stats([r.get("ms") for r in rows])["avg"],
                   "results": {r["host"]: r["result"] for r in rows}}, {"rows": rows}


class SnmpSim:
    """A small SNMP v1/v2c agent (system group + one interface) and trap/inform receiver.
    SNMPv3 is answered for engine discovery only."""

    def __init__(self, community, domain):
        self.community = community.encode()
        self.domain = domain.encode()
        self.engine_id = bytes.fromhex("80001f8804") + b"NetProbe-sim"
        self.t0 = time.time()
        self.traps = 0

    def mib(self):
        up = int((time.time() - self.t0) * 100) % 2 ** 32
        octets = int((time.time() - self.t0) * 125000) % 2 ** 32
        d = self.domain
        rows = {
            "1.3.6.1.2.1.1.1.0": (0x04, ("AST-IP NetProbe simulated SNMP agent %s" % __version__).encode()),
            "1.3.6.1.2.1.1.2.0": (0x06, "1.3.6.1.4.1.8072.3.2.10"),
            "1.3.6.1.2.1.1.3.0": (0x43, up), "1.3.6.1.2.1.1.4.0": (0x04, b"netops@" + d),
            "1.3.6.1.2.1.1.5.0": (0x04, b"sim-snmp." + d), "1.3.6.1.2.1.1.6.0": (0x04, b"NetProbe simulator"),
            "1.3.6.1.2.1.1.7.0": (0x02, 72), "1.3.6.1.2.1.2.1.0": (0x02, 1),
            "1.3.6.1.2.1.2.2.1.1.1": (0x02, 1), "1.3.6.1.2.1.2.2.1.2.1": (0x04, b"eth0"),
            "1.3.6.1.2.1.2.2.1.3.1": (0x02, 6), "1.3.6.1.2.1.2.2.1.5.1": (0x42, 1000000000),
            "1.3.6.1.2.1.2.2.1.7.1": (0x02, 1), "1.3.6.1.2.1.2.2.1.8.1": (0x02, 1),
            "1.3.6.1.2.1.2.2.1.10.1": (0x41, octets), "1.3.6.1.2.1.2.2.1.16.1": (0x41, octets // 2),
        }
        return sorted(((tuple(map(int, k.split("."))), k, t, v) for k, (t, v) in rows.items()))

    @staticmethod
    def _enc(tag, v):
        if tag == 0x02:
            return _bint(v)
        if tag == 0x06:
            return _boid(v)
        if tag == 0x04:
            return _tlv(0x04, v)
        return _buint(v, tag)

    def handle(self, data, peer):
        m = snmp_parse(data)
        if m["version"] == 3:
            if not m["engine_id"]:
                oid, what = "1.3.6.1.6.3.15.1.1.4.0", "SNMPv3 engine discovery -> report"
            else:
                oid, what = ("1.3.6.1.6.3.15.1.1.3.0",
                             "SNMPv3 request for user %r: only engine discovery is simulated" %
                             m["user"].decode("latin-1")[:32])
            rep = snmp_v3_msg(m["msgid"], 0, self.engine_id, 1, int(time.time() - self.t0), m["user"], 0xA8,
                              m["reqid"], [(oid, _buint(1, 0x41))])
            return rep, what
        vname = "v1" if m["version"] == 0 else "v2c"
        if m["community"] != self.community:
            return None, "SNMP%s %s with a wrong community (ignored)" % (vname, SNMP_PDUS.get(m["pdu"], "?"))
        mib, ptag, v1 = self.mib(), m["pdu"], m["version"] == 0
        keys = [r[0] for r in mib]
        out, err, idx = [], 0, 0

        def nxt(oid):
            t = tuple(int(x) for x in oid.split(".") if x)
            return next((r for r in mib if r[0] > t), None)

        reqs = [v[0] for v in m["varbinds"]]
        if ptag == 0xA0:
            for i, oid in enumerate(reqs):
                t = tuple(int(x) for x in oid.split(".") if x)
                r = mib[keys.index(t)] if t in keys else None
                if r:
                    out.append((oid, self._enc(r[2], r[3])))
                else:
                    out.append((oid, b"\x80\x00" if not v1 else b"\x05\x00"))
                    if v1 and not err:
                        err, idx = 2, i + 1
        elif ptag in (0xA1, 0xA5):
            nonrep, maxrep = (m["err"], min(max(m["idx"], 1), 50)) if ptag == 0xA5 else (len(reqs), 1)
            for i, oid in enumerate(reqs):
                cur = oid
                for _k in range(1 if i < nonrep else maxrep):
                    r = nxt(cur)
                    if not r:
                        out.append((cur, b"\x82\x00" if not v1 else b"\x05\x00"))
                        if v1 and not err:
                            err, idx = 2, i + 1
                        break
                    out.append((r[1], self._enc(r[2], r[3])))
                    cur = r[1]
        elif ptag == 0xA3:
            out = [(o, b"\x05\x00") for o in reqs]
            err, idx = (2 if v1 else 17), 1
        else:
            return None, "SNMP%s %s ignored" % (vname, SNMP_PDUS.get(ptag, hex(ptag)))
        names = ", ".join(oid_name(o) for o in reqs[:4]) + (" ..." if len(reqs) > 4 else "")
        return (snmp_msg(m["version"], self.community, 0xA2, m["reqid"], out, err, idx),
                "SNMP%s %s %s%s" % (vname, SNMP_PDUS[ptag], names, " -> %s" % SNMP_ERRORS.get(err) if err else ""))

    def handle_trap(self, data, peer):
        m = snmp_parse(data)
        self.traps += 1
        if m["version"] == 3:
            return None, "SNMPv3 notification (v3 users are not simulated: logged only)"
        vname = "v1" if m["version"] == 0 else "v2c"
        ok = m["community"] == self.community
        if m["pdu"] == 0xA4:
            what = "%s generic %d specific %d" % (m["enterprise"], m["generic"], m["specific"])
        else:
            what = next((snmp_value(t, v) for o, t, v in m["varbinds"] if o == TRAP_OID), "?")
        detail = "%s %s: %s, %d varbind(s)%s" % ("INFORM" if m["pdu"] == 0xA6 else "trap", vname,
                                                  oid_name(str(what)), len(m["varbinds"]),
                                                  "" if ok else " (community does not match)")
        if m["pdu"] == 0xA6 and ok:
            return snmp_msg(m["version"], self.community, 0xA2, m["reqid"],
                            [(o, _tlv(t, v)) for o, t, v in m["varbinds"]]), detail + " -> acknowledged"
        return None, detail


# ============================================================================ TACACS+
TAC_AUTHEN = {1: "PASS", 2: "FAIL", 3: "GETDATA", 4: "GETUSER", 5: "GETPASS", 6: "RESTART", 7: "ERROR",
              0x21: "FOLLOW"}
TAC_AUTHOR = {1: "PASS_ADD", 2: "PASS_REPL", 0x10: "FAIL", 0x11: "ERROR", 0x21: "FOLLOW"}


def _tac_pad(sid, key, ver, seq, n):
    out, prev = b"", b""
    while len(out) < n:
        prev = hashlib.md5(struct.pack("!I", sid) + key + bytes([ver, seq]) + prev).digest()
        out += prev
    return out[:n]


def _tac_xor(body, sid, key, ver, seq):
    return bytes(a ^ b for a, b in zip(body, _tac_pad(sid, key, ver, seq, len(body))))


def tac_pack(ver, typ, seq, sid, body, key):
    if key:
        body = _tac_xor(body, sid, key, ver, seq)
    return struct.pack("!BBBBII", ver, typ, seq, 0 if key else 1, sid, len(body)) + body


def tac_read(conn, key):
    ver, typ, seq, flags, sid, ln = struct.unpack("!BBBBII", _recvn(conn, 12))
    if ver >> 4 != 0xC or ln > 65535:
        raise ValueError("not a TACACS+ packet")
    body = _recvn(conn, ln)
    enc = not flags & 1
    if key and enc:
        body = _tac_xor(body, sid, key, ver, seq)
    return {"ver": ver, "typ": typ, "seq": seq, "flags": flags, "sid": sid, "body": body, "encrypted": enc}


def _authen_reply(b):
    if len(b) < 6:
        raise ValueError("short reply")
    status, flags, ml, dl = struct.unpack("!BBHH", b[:6])
    if 6 + ml + dl != len(b):
        raise ValueError("bad length")
    return status, flags, b[6:6 + ml].decode("latin-1"), b[6 + ml:]


def _author_reply(b):
    status, argc, ml, dl = struct.unpack("!BBHH", b[:6])
    lens = list(b[6:6 + argc])
    off = 6 + argc + ml + dl
    if off + sum(lens) != len(b):
        raise ValueError("bad length")
    args = []
    for n in lens:
        args.append(b[off:off + n].decode("latin-1"))
        off += n
    return status, b[6 + argc:6 + argc + ml].decode("latin-1"), args


def test_tacacs(job, servers="", secret="", username="", password="", mode="ascii", port=49, author=True,
                timeout=5, **_):
    if not secret:
        raise ValueError("enter the TACACS+ shared key")
    if not username:
        raise ValueError("enter a username")
    if mode not in ("ascii", "pap"):
        raise ValueError("mode must be ascii or pap")
    key, user, pw = secret.encode(), username.encode(), (password or "").encode()
    rows, worst = [], "pass"
    for server in _hosts(servers):
        row = {"server": server, "port": int(port), "mode": mode.upper(), "user": username}
        try:
            ip = socket.gethostbyname(server)
            t0 = time.time()
            s = socket.create_connection((ip, int(port)), timeout=float(timeout or 5))
            row["connect_ms"] = round((time.time() - t0) * 1000, 2)
            with s:
                sid, rem = random.getrandbits(32), local_ip(ip).encode()
                ver = 0xC1 if mode == "pap" else 0xC0
                data = pw if mode == "pap" else b""
                start = struct.pack("!BBBBBBBB", 1, 1, 2 if mode == "pap" else 1, 1, len(user), 7, len(rem),
                                    len(data)) + user + b"netprobe"[:7] + rem + data
                t1 = time.time()
                s.sendall(tac_pack(ver, 1, 1, sid, start, key))
                prompts = []
                for _i in range(5):
                    try:
                        r = tac_read(s, key)
                    except EOFError:
                        raise EOFError("connection closed without a reply") from None
                    try:
                        status, _f, msg, _d = _authen_reply(r["body"])
                    except (ValueError, struct.error):
                        raise PermissionError("reply could not be decoded: the shared key does not match") from None
                    if msg:
                        prompts.append(msg.strip())
                    if status in (4, 5, 3):  # GETUSER / GETPASS / GETDATA -> CONTINUE
                        ans = user if status == 4 else pw
                        cont = struct.pack("!HHB", len(ans), 0, 0) + ans
                        s.sendall(tac_pack(r["ver"], 1, r["seq"] + 1, sid, cont, key))
                        continue
                    break
                row.update(authen=TAC_AUTHEN.get(status, str(status)), authen_ms=round((time.time() - t1) * 1000, 2),
                           prompts=prompts)
            if row["authen"] == "PASS":
                row["status"] = "pass"
                if _bool(author):
                    with socket.create_connection((ip, int(port)), timeout=float(timeout or 5)) as s2:
                        sid = random.getrandbits(32)
                        args = [b"service=shell", b"cmd="]
                        req = struct.pack("!BBBBBBBB", 6, 1, 1, 1, len(user), 7, len(rem), len(args)) + \
                            bytes(len(a) for a in args) + user + b"netprobe"[:7] + rem + b"".join(args)
                        s2.sendall(tac_pack(0xC0, 2, 1, sid, req, key))
                        st, msg, got = _author_reply(tac_read(s2, key)["body"])
                        row.update(author=TAC_AUTHOR.get(st, str(st)), author_args=got)
                        if st not in (1, 2):
                            row["status"] = "warn"
                            row["hint"] = ("Login works but shell authorization was refused (%s). Check the "
                                           "device admin authorization policy / shell profile." % row["author"])
            elif row["authen"] == "FAIL":
                row["status"] = "warn"
                row["hint"] = ("The server and shared key are fine, but the credentials were rejected. Check "
                               "the user in the identity store and the device admin policy set.")
            else:
                row["status"] = "fail"
                row["hint"] = "The server answered %s." % row["authen"]
        except PermissionError as e:
            row.update(status="fail", authen="bad key", hint=str(e))
        except EOFError as e:
            row.update(status="fail", authen="no reply",
                       hint="%s. Usually the shared key is wrong or this probe is not defined as a network "
                            "device (ISE closes the connection silently)." % e)
        except (OSError, ValueError, struct.error) as e:
            row.update(status="fail", authen="error", error=str(e) or type(e).__name__)
        job.log("%s: %s%s" % (server, row["authen"], " / authorization %s %s" % (
            row["author"], " ".join(row.get("author_args", []))) if row.get("author") else ""))
        rows.append(row)
        worst = _worse(worst, row["status"])
    if not rows:
        raise ValueError("enter the TACACS+ server address(es)")
    return worst, {"servers": len(rows), "results": {r["server"]: r["authen"] for r in rows},
                   "avg_ms": _stats([r.get("authen_ms") for r in rows])["avg"]}, {"rows": rows}


class TacacsSim:
    """TACACS+ server: ASCII and PAP login, shell authorization (priv-lvl=15) and accounting."""

    def __init__(self, key, user="", password=""):
        self.key, self.user, self.password = key.encode(), user, password

    def _ok(self, user, pw=None):
        if self.user and user != self.user:
            return False
        return pw is None or not self.user or pw == self.password

    def serve(self, conn, peer, log):
        conn.settimeout(60)
        sessions = {}
        while True:
            try:
                p = tac_read(conn, self.key)
            except (EOFError, OSError):
                return None
            except ValueError:
                log("not a TACACS+ packet")
                return None
            if not p["encrypted"]:
                log("unencrypted packet refused (a shared key is configured)")
                return None
            b, sid = p["body"], p["sid"]
            try:
                if p["typ"] == 1:
                    reply = self._authen(p, b, sessions, log)
                elif p["typ"] == 2:
                    reply = self._author(b, log)
                elif p["typ"] == 3:
                    reply = self._acct(b, log)
                else:
                    return None
            except (ValueError, struct.error, IndexError):
                log("packet could not be decoded: wrong shared key on the client?")
                return None
            if reply is None:
                return None
            conn.sendall(tac_pack(p["ver"], p["typ"], p["seq"] + 1, sid, reply, self.key))

    @staticmethod
    def _areply(status, msg=b"", flags=0):
        return struct.pack("!BBHH", status, flags, len(msg), 0) + msg

    def _authen(self, p, b, sessions, log):
        sid = p["sid"]
        if p["seq"] == 1:
            _act, _pl, atype, _svc, ul, pl, rl, dl = struct.unpack("!BBBBBBBB", b[:8])
            if 8 + ul + pl + rl + dl != len(b):
                raise ValueError("bad START")
            user = b[8:8 + ul].decode("latin-1")
            data = b[8 + ul + pl + rl:].decode("latin-1")
            if atype == 2:  # PAP
                ok = self._ok(user, data)
                log("PAP login %s -> %s" % (user, "PASS" if ok else "FAIL"))
                return self._areply(1 if ok else 2)
            if atype != 1:
                log("authentication type %d not simulated (use ASCII or PAP)" % atype)
                return self._areply(7, b"authentication type not simulated")
            sessions[sid] = {"user": user}
            return self._areply(5, b"Password: ", 1) if user else self._areply(4, b"Username: ")
        st = sessions.get(sid)
        ul, dl, flags = struct.unpack("!HHB", b[:5])
        if 5 + ul + dl != len(b) or st is None:
            raise ValueError("bad CONTINUE")
        if flags & 1:
            sessions.pop(sid, None)
            return None
        ans = b[5:5 + ul].decode("latin-1")
        if not st["user"]:
            st["user"] = ans
            return self._areply(5, b"Password: ", 1)
        ok = self._ok(st["user"], ans)
        log("ASCII login %s -> %s" % (st["user"], "PASS" if ok else "FAIL"))
        sessions.pop(sid, None)
        return self._areply(1 if ok else 2, b"" if ok else b"Authentication failed")

    def _author(self, b, log):
        _m, _pl, _at, _svc, ul, pl, rl, argc = struct.unpack("!BBBBBBBB", b[:8])
        lens = list(b[8:8 + argc])
        off = 8 + argc
        if off + ul + pl + rl + sum(lens) != len(b):
            raise ValueError("bad REQUEST")
        user = b[off:off + ul].decode("latin-1")
        off += ul + pl + rl
        args = []
        for n in lens:
            args.append(b[off:off + n].decode("latin-1"))
            off += n
        ok = self._ok(user)
        out = [b"priv-lvl=15"] if ok and "service=shell" in args else []
        log("authorization %s for %s -> %s" % (" ".join(args), user, "PASS_ADD " + " ".join(
            a.decode() for a in out) if ok else "FAIL"))
        return struct.pack("!BBHH", 1 if ok else 0x10, len(out), 0, 0) + bytes(len(a) for a in out) + b"".join(out)

    def _acct(self, b, log):
        flags, _m, _pl, _at, _svc, ul = struct.unpack("!BBBBBB", b[:6])
        argc = b[8]
        user = b[9 + argc:9 + argc + ul].decode("latin-1")
        log("accounting %s record for %s" % ({2: "start", 4: "stop", 8: "watchdog"}.get(flags & 0x0E, "update"),
                                             user))
        return struct.pack("!HHB", 0, 0, 1)


# ============================================================================ SIP + RTP
SIP_COMPACT = {"v": "via", "f": "from", "t": "to", "i": "call-id", "m": "contact", "l": "content-length",
               "c": "content-type", "k": "supported"}
RTP_MARK = b"NPRTP"


def sip_parse(data):
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("utf-8", "replace").split("\r\n")
    hdrs = []
    for ln in lines[1:]:
        if ln[:1] in (" ", "\t") and hdrs:
            hdrs[-1] = (hdrs[-1][0], hdrs[-1][1] + " " + ln.strip())
            continue
        n, _, v = ln.partition(":")
        n = n.strip().lower()
        hdrs.append((SIP_COMPACT.get(n, n), v.strip()))
    m = {"start": lines[0], "headers": hdrs, "body": body}
    parts = lines[0].split(" ", 2)
    if parts[0] == "SIP/2.0" and len(parts) > 1 and parts[1].isdigit():
        m.update(status=int(parts[1]), reason=parts[2] if len(parts) > 2 else "")
    elif len(parts) == 3 and parts[2].startswith("SIP/"):
        m.update(method=parts[0].upper(), uri=parts[1])
    else:
        raise ValueError("not a SIP message")
    return m


def _h(m, name, default=""):
    return next((v for n, v in m["headers"] if n == name), default)


def sip_read_stream(conn, buf=b""):
    """Read one SIP message from a TCP/TLS stream -> (message bytes, leftover)."""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(65535)
        if not chunk:
            raise EOFError()
        buf += chunk
        if len(buf) > 65535:
            raise ValueError("SIP header too long")
        buf = buf.lstrip(b"\r\n")  # keep-alive CRLFs
    head, _, rest = buf.partition(b"\r\n\r\n")
    mlen = re.search(rb"(?im)^(?:content-length|l)\s*:\s*(\d+)", head)
    n = int(mlen.group(1)) if mlen else 0
    if n > 65535:
        raise ValueError("SIP body too long")
    while len(rest) < n:
        chunk = conn.recv(65535)
        if not chunk:
            raise EOFError()
        rest += chunk
    return head + b"\r\n\r\n" + rest[:n], rest[n:]


def sdp_media(body):
    t = body.decode("latin-1")
    c = re.search(r"(?m)^c=IN IP4 (\S+)", t)
    m = re.search(r"(?m)^m=audio (\d+) RTP/\S+ ([\d ]+)", t)
    return (c.group(1) if c else None, int(m.group(1)) if m else None,
            [int(x) for x in m.group(2).split()] if m else [])


class SipSim:
    """SIP registrar / auto-answering endpoint. INVITEs are answered with an SDP that points to an RTP echo
    port; RTP is echoed (with the DSCP it arrived with) only to addresses that set up a call."""

    def __init__(self, rtp_ports, user=""):
        self.rtp_ports, self.user = list(rtp_ports), user
        self.rr = 0
        self.allowed = {}  # ip -> expiry
        self.streams = {}  # (ip, port, ssrc) -> first seen
        self.calls = 0

    def handle(self, data, peer, transport, dscp, lip):
        m = sip_parse(data)
        if "status" in m:
            return [], None
        meth = m["method"]
        frm = re.search(r"sip:([^@;>]+)@", _h(m, "from"))
        frm_user = frm.group(1) if frm else ""
        if meth == "ACK":
            return [], "ACK from %s" % frm_user
        if meth == "OPTIONS":
            return [self._resp(m, peer, 200, "OK", dscp, ["Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, REGISTER",
                                                            "Accept: application/sdp"])], "OPTIONS -> 200 OK"
        if meth == "REGISTER":
            to = re.search(r"sip:([^@;>]+)@", _h(m, "to"))
            aor = to.group(1) if to else ""
            if self.user and aor != self.user:
                return [self._resp(m, peer, 403, "Forbidden", dscp)], "REGISTER %s -> 403 (not the accepted user)" % aor
            exp = min(int(_h(m, "expires", "3600") or 3600), 3600) if _h(m, "expires", "3600").isdigit() else 3600
            extra = ["Expires: %d" % exp]
            if _h(m, "contact"):
                extra.append("Contact: %s;expires=%d" % (_h(m, "contact").split(";expires")[0], exp))
            return [self._resp(m, peer, 200, "OK", dscp, extra)], "REGISTER %s (%s) -> 200 OK, expires %d" % (
                aor, transport, exp)
        if meth == "INVITE":
            if self.user and frm_user != self.user:
                return [self._resp(m, peer, 403, "Forbidden", dscp)], "INVITE from %s -> 403" % frm_user
            port = self.rtp_ports[self.rr % len(self.rtp_ports)]
            self.rr += 1
            self.calls += 1
            cip, _cport, pts = sdp_media(m["body"])
            pt = next((p for p in pts if p in (0, 8)), 0)
            for ip in {peer[0], cip}:
                if ip:
                    self.allowed[ip] = time.time() + 3600
            sdp = ("v=0\r\no=netprobe %d 1 IN IP4 %s\r\ns=NetProbe RTP echo\r\nc=IN IP4 %s\r\nt=0 0\r\n"
                   "m=audio %d RTP/AVP %d\r\na=rtpmap:%d %s/8000\r\na=ptime:20\r\na=sendrecv\r\n" % (
                       random.getrandbits(31), lip, lip, port, pt, pt, "PCMU" if pt == 0 else "PCMA")).encode()
            return ([self._resp(m, peer, 100, "Trying", dscp),
                     self._resp(m, peer, 200, "OK", dscp, ["Contact: <sip:echo@%s>" % lip], sdp)],
                    "INVITE from %s (%s) -> 200 OK, RTP echo on udp/%d" % (frm_user or "?", transport, port))
        if meth in ("BYE", "CANCEL"):
            return [self._resp(m, peer, 200, "OK", dscp)], "%s -> 200 OK" % meth
        return [self._resp(m, peer, 501, "Not Implemented", dscp)], "%s -> 501" % meth

    def _resp(self, m, peer, code, reason, dscp, extra=(), body=b""):
        vias = [v for n, v in m["headers"] if n == "via"]
        if vias:
            top = vias[0] + ";received=%s" % peer[0] if "received=" not in vias[0] else vias[0]
            vias[0] = re.sub(r";rport(?=;|$)", ";rport=%d" % peer[1], top)
        to = _h(m, "to")
        if code > 100 and ";tag=" not in to:
            to += ";tag=np%08x" % random.getrandbits(32)
        lines = ["SIP/2.0 %d %s" % (code, reason)] + ["Via: " + v for v in vias] + [
            "From: " + _h(m, "from"), "To: " + to, "Call-ID: " + _h(m, "call-id"), "CSeq: " + _h(m, "cseq"),
            "Server: AST-IP NetProbe simulator %s" % __version__, "X-NetProbe-Seen-From: %s:%d" % peer]
        if dscp is not None:
            lines.append("X-NetProbe-DSCP: %d" % dscp)
        if m["body"]:
            lines.append("X-NetProbe-Body-MD5: " + hashlib.md5(m["body"]).hexdigest())
        lines += list(extra)
        if body:
            lines.append("Content-Type: application/sdp")
        lines.append("Content-Length: %d" % len(body))
        return ("\r\n".join(lines) + "\r\n\r\n").encode() + body

    def rtp(self, data, peer, dscp):
        if self.allowed.get(peer[0], 0) < time.time():
            return None, None
        if len(data) < 12 or data[0] >> 6 != 2:
            return None, None
        hl = 12 + 4 * (data[0] & 0x0F)
        if data[0] & 0x10 and len(data) >= hl + 4:
            hl += 4 + 4 * struct.unpack("!H", data[hl + 2:hl + 4])[0]
        if data[hl:hl + 5] == RTP_MARK and len(data) > hl + 5:
            data = data[:hl + 5] + bytes([255 if dscp is None else dscp]) + data[hl + 6:]
        key = (peer[0], peer[1], data[8:12])
        detail = None
        if key not in self.streams:
            if len(self.streams) > 2000:
                self.streams.clear()
            self.streams[key] = time.time()
            detail = "RTP stream from %s:%d arrived with DSCP %s - echoing" % (peer[0], peer[1], _dscp_name(dscp))
        return {"data": data, "tos": (dscp or 0) << 2}, detail


def test_sip(job, server="", transport="udp", port=0, mode="options", user="netprobe", domain="", duration=10,
             dscp_signal=24, dscp_media=46, timeout=4, verify_tls=False, **_):
    if transport not in ("udp", "tcp", "tls") or mode not in ("options", "register", "call"):
        raise ValueError("invalid transport or mode")
    if not server:
        raise ValueError("enter the SIP server")
    port = int(port or (5061 if transport == "tls" else 5060))
    duration = max(2, min(int(duration or 10), 60))
    dscp_signal, dscp_media, timeout = int(dscp_signal or 0), int(dscp_media or 0), max(1.0, float(timeout or 4))
    if not re.match(r"^[A-Za-z0-9._+-]{1,64}$", user or ""):
        raise ValueError("invalid SIP user name")
    ip = socket.gethostbyname(server)
    domain = domain or server
    row = {"server": server, "transport": transport.upper(), "port": port, "mode": mode}
    findings = []
    if transport == "udp":
        sig = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        set_tos(sig, dscp_signal)
        sig.connect((ip, port))
    else:
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        set_tos(raw, dscp_signal)
        raw.settimeout(timeout)
        try:
            raw.connect((ip, port))
        except (OSError, socket.timeout) as e:
            raw.close()
            row.update(status="fail", result="no connection", error=str(e) or type(e).__name__)
            return "fail", {"server": server, "result": row["result"]}, {"rows": [row]}
        if transport == "tls":
            ctx = ssl.create_default_context()
            if not _bool(verify_tls):
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            try:
                raw = ctx.wrap_socket(raw, server_hostname=server)
            except (ssl.SSLError, OSError) as e:
                raw.close()
                row.update(status="fail", result="TLS error", error=str(e))
                return "fail", {"server": server, "result": row["result"]}, {"rows": [row]}
            row["tls"] = raw.version()
        sig = raw
    lip, lport = sig.getsockname()[:2]
    row["local"] = "%s:%d" % (lip, lport)
    call_id = "%s@%s" % (os.urandom(8).hex(), lip)
    ftag = os.urandom(4).hex()
    state = {"buf": b"", "cseq": 0}

    def request(method, ruri, to_user, extra=(), body=b"", to_tag="", cseq=None):
        if cseq is None:
            state["cseq"] += 1
        n = cseq or state["cseq"]
        lines = ["%s %s SIP/2.0" % (method, ruri),
                 "Via: SIP/2.0/%s %s:%d;branch=z9hG4bK%s;rport" % (transport.upper(), lip, lport, os.urandom(6).hex()),
                 "Max-Forwards: 70", "From: <sip:%s@%s>;tag=%s" % (user, domain, ftag),
                 "To: <sip:%s@%s>%s" % (to_user, domain, ";tag=" + to_tag if to_tag else ""),
                 "Call-ID: " + call_id, "CSeq: %d %s" % (n, method),
                 "Contact: <sip:%s@%s:%d;transport=%s>" % (user, lip, lport, transport),
                 "User-Agent: AST-IP NetProbe %s" % __version__] + list(extra)
        if body:
            lines.append("Content-Type: application/sdp")
        lines.append("Content-Length: %d" % len(body))
        return ("\r\n".join(lines) + "\r\n\r\n").encode() + body, n

    def transact(pkt, n, method, wait):
        """Send (retransmitting on UDP) and return (final response, provisional codes, first-response ms)."""
        t0, prov, first = time.time(), [], None
        end, nxt, iv = t0 + wait, t0, 0.5
        while time.time() < end:
            if time.time() >= nxt and (transport == "udp" or nxt == t0):
                sig.send(pkt) if transport == "udp" else sig.sendall(pkt)
                nxt, iv = time.time() + iv, min(iv * 2, 4)
                if transport != "udp":
                    nxt = end
            buffered = transport != "udp" and (b"\r\n\r\n" in state["buf"] or
                                               (transport == "tls" and sig.pending()))
            if not buffered:
                r, _, _ = select.select([sig], [], [], max(0.01, min(nxt, end) - time.time()))
                if not r:
                    continue
            try:
                if transport == "udp":
                    data = sig.recv(65535)
                else:
                    data, state["buf"] = sip_read_stream(sig, state["buf"])
                m = sip_parse(data)
            except ConnectionRefusedError:
                raise ConnectionRefusedError("ICMP port unreachable") from None
            except (ValueError, EOFError, OSError):
                continue
            if "status" not in m or _h(m, "call-id") != call_id or _h(m, "cseq") != "%d %s" % (n, method):
                continue
            first = first or round((time.time() - t0) * 1000, 2)
            if m["status"] < 200:
                prov.append(m["status"])
                end = max(end, time.time() + 30) if method == "INVITE" else end
                nxt = end
                continue
            return m, prov, first
        return None, prov, first

    def analyse(m, body=b""):
        top = _h(m, "via")
        rec = re.search(r";received=([^;\s]+)", top)
        rp = re.search(r";rport=(\d+)", top)
        seen = "%s:%s" % (rec.group(1) if rec else lip, rp.group(1) if rp else lport)
        row["seen_as"] = seen
        if seen != "%s:%d" % (lip, lport):
            findings.append(("info", "NAT between this probe and the server: the server sees this probe as %s "
                                     "(local %s:%d)." % (seen, lip, lport)))
        sv = _h(m, "server") or _h(m, "user-agent")
        if sv:
            row["server_agent"] = sv
        xd = _h(m, "x-netprobe-dscp")
        if xd.isdigit():
            row["signal_dscp_received"] = int(xd)
            if int(xd) != dscp_signal:
                findings.append(("warn", "SIP signalling was sent as %s but arrived as %s: re-marked on the way." % (
                    _dscp_name(dscp_signal), _dscp_name(int(xd)))))
        md = _h(m, "x-netprobe-body-md5")
        if md and body and md != hashlib.md5(body).hexdigest():
            row["sip_alg"] = True
            findings.append(("warn", "The SDP arrived modified: a SIP ALG (firewall/router SIP inspection) "
                                     "rewrote the message. SIP ALGs commonly cause one-way audio and "
                                     "registration problems."))
        elif md and body:
            row["sip_alg"] = False
        if _h(m, "x-netprobe-seen-from"):
            row["far_end"] = "NetProbe simulator"

    status = "pass"
    try:
        if mode == "options":
            pkt, n = request("OPTIONS", "sip:%s:%d" % (server, port), "ping")
            m, prov, ms = transact(pkt, n, "OPTIONS", timeout)
            if not m:
                raise TimeoutError()
            row.update(code=m["status"], reason=m["reason"], rtt_ms=ms, allow=_h(m, "allow"))
            analyse(m)
            if m["status"] >= 500 or m["status"] == 408:
                status = "warn"
            elif m["status"] >= 300:
                findings.append(("info", "The server is reachable and answered %d %s to OPTIONS (many servers "
                                         "do)." % (m["status"], m["reason"])))
        elif mode == "register":
            pkt, n = request("REGISTER", "sip:%s" % domain, user, ["Expires: 60"])
            m, prov, ms = transact(pkt, n, "REGISTER", timeout)
            if not m:
                raise TimeoutError()
            row.update(code=m["status"], reason=m["reason"], rtt_ms=ms)
            analyse(m)
            if m["status"] in (401, 407):
                findings.append(("info", "The registrar is reachable and asks for digest authentication "
                                         "(credentials are not tested)."))
            elif 200 <= m["status"] < 300:
                pkt, n = request("REGISTER", "sip:%s" % domain, user, ["Expires: 0"])
                transact(pkt, n, "REGISTER", timeout)
                row["unregistered"] = True
            else:
                status = "warn"
                findings.append(("warn", "The registrar refused the registration: %d %s." % (
                    m["status"], m["reason"])))
        else:
            rtp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            rtp.setsockopt(socket.IPPROTO_IP, IP_RECVTOS, 1)
            set_tos(rtp, dscp_media)
            rtp.bind((lip, 0))
            rport = rtp.getsockname()[1]
            sdp = ("v=0\r\no=netprobe %d 1 IN IP4 %s\r\ns=NetProbe\r\nc=IN IP4 %s\r\nt=0 0\r\n"
                   "m=audio %d RTP/AVP 0 8\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=ptime:20\r\n"
                   "a=sendrecv\r\n" % (random.getrandbits(31), lip, lip, rport)).encode()
            pkt, n = request("INVITE", "sip:echo@%s:%d" % (server, port), "echo", [], sdp)
            job.log("INVITE sip:echo@%s:%d over %s" % (server, port, transport.upper()))
            m, prov, ms = transact(pkt, n, "INVITE", max(timeout, 8))
            if not m:
                rtp.close()
                raise TimeoutError()
            row.update(code=m["status"], reason=m["reason"], setup_ms=ms, provisional=prov)
            analyse(m, sdp)
            totag = re.search(r";tag=([^;\s]+)", _h(m, "to"))
            ack, _n = request("ACK", "sip:echo@%s:%d" % (server, port), "echo",
                              to_tag=totag.group(1) if totag else "", cseq=n)
            sig.send(ack) if transport == "udp" else sig.sendall(ack)
            if not 200 <= m["status"] < 300:
                rtp.close()
                status = "warn"
                findings.append(("warn", "The call was not answered: %d %s." % (m["status"], m["reason"])))
            else:
                mip, mport, pts = sdp_media(m["body"])
                row["media_to"] = "%s:%s" % (mip, mport)
                if not mip or not mport:
                    raise ValueError("the 200 OK carried no usable SDP")
                pt = pts[0] if pts else 0
                job.log("call answered in %s ms; sending %ds of RTP (%s, %s) to %s:%d" % (
                    ms, duration, "PCMU" if pt == 0 else "PCMA" if pt == 8 else pt, _dscp_name(dscp_media), mip, mport))
                row["rtp"] = _rtp_run(job, rtp, (mip, mport), pt, duration, dscp_media)
                rtp.close()
                bye, n2 = request("BYE", "sip:echo@%s:%d" % (server, port), "echo",
                                  to_tag=totag.group(1) if totag else "")
                mb, _p, _ms = transact(bye, n2, "BYE", timeout)
                row["bye"] = mb["status"] if mb else None
                r = row["rtp"]
                if not r["received"]:
                    status = "fail" if row.get("far_end") else "warn"
                    findings.append(("fail" if row.get("far_end") else "warn",
                                     "Signalling works but no RTP came back: media is blocked or not NAT-mapped "
                                     "(udp/%d), the classic cause of one-way or no audio." % mport if row.get(
                                         "far_end") else "No RTP came back. Media echo needs a NetProbe simulator "
                                                         "(or an echo extension) at the far end."))
                else:
                    if r["loss_pct"] > 1 or (r["mos"] or 5) < 4.0:
                        status = _worse(status, "warn")
                        findings.append(("warn", "Voice quality is degraded: %.1f%% loss, %.1f ms jitter, MOS %s." % (
                            r["loss_pct"], r["jitter_ms"], r["mos"])))
                    fwd = r.get("dscp_forward")
                    if fwd is not None and fwd != dscp_media:
                        status = _worse(status, "warn")
                        findings.append(("warn", "Media was sent as %s but arrived as %s: re-marked on the way to "
                                                 "the far end." % (_dscp_name(dscp_media), _dscp_name(fwd))))
                    ret = r.get("dscp_return")
                    if ret is not None and fwd is not None and ret != fwd:
                        status = _worse(status, "warn")
                        findings.append(("warn", "Media from the far end was marked %s but arrived here as %s: the "
                                                 "return path re-marks it." % (_dscp_name(fwd), _dscp_name(ret))))
    except TimeoutError:
        status = "fail"
        row.update(result="no answer")
        findings.append(("fail", "No SIP response from %s/%d. Check that the server listens on that transport "
                                 "and port, and that firewalls permit it (UDP SIP is often silently dropped)." % (
                                     transport, port)))
    except ConnectionRefusedError:
        status = "fail"
        row.update(result="port unreachable")
        findings.append(("fail", "ICMP port unreachable: nothing listens on %s/%d." % (transport, port)))
    except (OSError, ValueError) as e:
        status = "fail"
        row.update(result="error", error=str(e) or type(e).__name__)
    finally:
        sig.close()
    if any(f[0] == "warn" for f in findings):
        status = _worse(status, "warn")
    row["result"] = row.get("result") or "%s %s" % (row.get("code", ""), row.get("reason", ""))
    row["findings"] = [{"level": a, "text": b} for a, b in findings]
    row["status"] = status
    r = row.get("rtp") or {}
    return status, {"server": server, "mode": mode, "transport": transport.upper(), "result": row["result"],
                    "rtt_ms": row.get("rtt_ms") or row.get("setup_ms"), "mos": r.get("mos"),
                    "loss_pct": r.get("loss_pct"), "jitter_ms": r.get("jitter_ms"),
                    "nat": "seen_as" in row and row["seen_as"] != row["local"], "sip_alg": row.get("sip_alg")}, {
        "rows": [row]}


def _rtp_run(job, sock, dest, pt, duration, dscp):
    ssrc, seq, ts = random.getrandbits(32), random.getrandbits(16), random.getrandbits(32)
    fill = b"\xff" if pt == 0 else b"\xd5"
    sent, got, rtts, fwd, ret = 0, {}, [], {}, {}
    jitter, prev = 0.0, None
    start = time.time()
    nxt, stop = start, start + duration
    sock.setblocking(False)
    while True:
        now = time.time()
        if now < stop and now >= nxt:
            payload = RTP_MARK + b"\xff" + struct.pack("!dI", now, sent)
            pkt = struct.pack("!BBHII", 0x80, (0x80 if sent == 0 else 0) | pt, seq, ts, ssrc) + payload
            pkt += fill * (172 - len(pkt))
            try:
                sock.sendto(pkt, dest)
            except OSError:
                pass
            sent, seq, ts, nxt = sent + 1, (seq + 1) & 0xFFFF, (ts + 160) & 0xFFFFFFFF, nxt + 0.02
        if now >= stop + 1.0:
            break
        r, _, _ = select.select([sock], [], [], max(0.001, min(nxt, stop + 1.0) - time.time()) if now < stop else
                                max(0.001, stop + 1.0 - time.time()))
        if not r:
            continue
        try:
            data, anc, _f, _p = sock.recvmsg(2048, socket.CMSG_SPACE(4))
        except (BlockingIOError, OSError):
            continue
        t = time.time()
        if len(data) < 12 + 18 or data[12:17] != RTP_MARK:
            continue
        st, n = struct.unpack("!dI", data[18:30])
        if n in got:
            continue
        got[n] = t
        rtts.append((t - st) * 1000)
        if data[17] != 255:
            fwd[data[17]] = fwd.get(data[17], 0) + 1
        tos = recv_tos(anc)
        if tos is not None:
            ret[tos >> 2] = ret.get(tos >> 2, 0) + 1
        if prev is not None:
            d = (t - prev[0]) - (st - prev[1])
            jitter += (abs(d) * 1000 - jitter) / 16
        prev = (t, st)
    loss = round(100.0 * (sent - len(got)) / sent, 2) if sent else 100.0
    rs = _stats(rtts)
    out = {"sent": sent, "received": len(got), "loss_pct": loss, "rtt": rs, "jitter_ms": round(jitter, 3),
           "mos": mos(rs["avg"] / 2, jitter, loss) if rtts else None,
           "dscp_forward": max(fwd, key=fwd.get) if fwd else None, "dscp_forward_seen": fwd,
           "dscp_return": max(ret, key=ret.get) if ret else None, "dscp_return_seen": ret}
    job.log("RTP: %d sent, %d echoed, loss %.2f%%, rtt %s ms, jitter %.2f ms, MOS %s" % (
        sent, len(got), loss, rs["avg"], jitter, out["mos"]))
    return out


TESTS = {"dhcp": test_dhcp, "syslog": test_syslog, "snmp": test_snmp, "tacacs": test_tacacs, "sip": test_sip}
