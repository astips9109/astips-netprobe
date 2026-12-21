# Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved.
# Proprietary and confidential. Unauthorized copying, distribution or use is prohibited.
"""Service simulator: make a NetProbe probe answer like the infrastructure services it tests.

Run it on the far-end probe, then point the Service tests at that probe's address. It lets an
admin prove a path end to end (routing, ACLs, firewall rules, NAT, QoS) for DNS, NTP, RADIUS,
printing, Active Directory / domain controller and HTTP(S) traffic before, or without, the real
servers. Every listener counts hits and records the client and, for UDP, the DSCP it arrived
with. Nothing a client sends is stored: print jobs are counted and discarded.

Listeners bind the services' standard ports, so the probe must run as root (or with
CAP_NET_BIND_SERVICE), and a port already used by another program is reported, not fatal.
"""
import collections
import datetime
import hashlib
import hmac
import ipaddress
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time

from . import __version__
from .perf import IP_RECVTOS, recv_tos
from .services import (NTP_DELTA, QTYPE_NAMES, _ber, _ber_int, _ber_read, _dec_name,
                       _enc_name)

SERVICES = {
    "dns": "DNS", "ntp": "NTP", "radius": "RADIUS / ISE", "print": "Printing",
    "ad": "AD / Domain controller", "http": "HTTP / HTTPS", "tcp": "Extra TCP ports",
}
# (service, proto, port, handler name, tls)
LISTENERS = {
    "dns": [("udp", 53, "dns_udp", False), ("tcp", 53, "dns_tcp", False)],
    "ntp": [("udp", 123, "ntp", False)],
    "radius": [("udp", 1812, "radius_auth", False), ("udp", 1813, "radius_acct", False)],
    "print": [("tcp", 9100, "jetdirect", False), ("tcp", 515, "lpd", False),
              ("tcp", 631, "ipp", False)],
    "ad": [("tcp", 88, "accept", False), ("udp", 88, "count", False), ("tcp", 135, "accept", False),
           ("tcp", 139, "accept", False), ("tcp", 389, "ldap", False), ("udp", 389, "cldap", False),
           ("tcp", 445, "accept", False), ("tcp", 464, "accept", False),
           ("tcp", 636, "ldap", True), ("tcp", 3268, "ldap", False), ("tcp", 3269, "ldap", True),
           ("tcp", 5985, "accept", False), ("tcp", 9389, "accept", False)],
    "http": [("tcp", 80, "http", False), ("tcp", 443, "http", True)],
}
MAX_CONN = 256
CONN_TIMEOUT = 15
MAX_BODY = 64 * 1024 * 1024
DOMAIN_RE = re.compile(r"^(?=.{1,200}$)([a-z0-9-]{1,63}\.)+[a-z][a-z0-9-]{0,62}$")


def _now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S.0Z")


def local_ip_for(peer_ip):
    """The address of this probe as seen from peer_ip (the source we would route back with)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((peer_ip, 9))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def make_cert(directory, cn):
    """Self-signed certificate for LDAPS / GC-SSL / HTTPS (needs the openssl CLI)."""
    os.makedirs(directory, exist_ok=True)
    cert, key = os.path.join(directory, "sim-cert.pem"), os.path.join(directory, "sim-key.pem")
    fresh = os.path.exists(cert) and time.time() - os.path.getmtime(cert) < 300 * 86400
    if not fresh:
        exe = shutil.which("openssl")
        if not exe:
            raise RuntimeError("openssl not installed - TLS listeners unavailable")
        old = os.umask(0o077)
        try:
            subprocess.run([exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
                            "-days", "365", "-keyout", key, "-out", cert,
                            "-subj", "/O=AST-IP NetProbe simulator/CN=%s" % cn,
                            "-addext", "subjectAltName=DNS:%s" % cn],
                           check=True, capture_output=True, timeout=60)
        finally:
            os.umask(old)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return ctx


class Simulator:
    def __init__(self, services, bind="0.0.0.0", domain="netprobe.test", answer_ip="",
                 radius_secret="", radius_user="", radius_password="", vlan="",
                 extra_tcp=(), cert_dir="data"):
        self.services = [s for s in SERVICES if s in set(services)]
        if "ad" in self.services:  # a DC also serves DNS (SRV discovery) and time
            for dep in ("dns", "ntp"):
                if dep not in self.services:
                    self.services.append(dep)
        self.bind, self.domain = bind, domain.lower().strip(".")
        self.answer_ip = answer_ip
        self.secret = radius_secret.encode()
        self.r_user, self.r_pass, self.vlan = radius_user, radius_password, str(vlan or "")
        self.extra_tcp = list(extra_tcp)
        self.cert_dir = cert_dir
        self.dc_name = "sim-dc1." + self.domain
        self.running = False
        self.started = None
        self.listeners = []
        self.events = collections.deque(maxlen=300)
        self.conn_sem = threading.BoundedSemaphore(MAX_CONN)
        self.lock = threading.Lock()
        self.jobs_received = 0

    # ------------------------------------------------------------- lifecycle
    def start(self):
        self.running, self.started = True, time.time()
        tls_ctx, tls_err = None, None
        plan = []
        for svc in self.services:
            for proto, port, handler, tls in LISTENERS.get(svc, []):
                plan.append((svc, proto, port, handler, tls))
        for port in self.extra_tcp:
            if not any(p[1] == "tcp" and p[2] == port for p in plan):
                plan.append(("tcp", "tcp", port, "accept", False))
        if any(p[4] for p in plan):
            try:
                tls_ctx = make_cert(self.cert_dir, self.dc_name)
            except (RuntimeError, OSError, ssl.SSLError, subprocess.SubprocessError) as e:
                tls_err = str(e)
        for svc, proto, port, handler, tls in plan:
            L = {"service": svc, "proto": proto, "port": port, "handler": handler, "tls": tls,
                 "ok": False, "error": None, "hits": 0, "last_peer": None, "last_ts": None,
                 "sock": None}
            self.listeners.append(L)
            if tls and not tls_ctx:
                L["error"] = tls_err or "TLS unavailable"
                continue
            try:
                fam = socket.AF_INET6 if ":" in self.bind else socket.AF_INET
                s = socket.socket(fam, socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM)
                if proto == "tcp":  # (on UDP, SO_REUSEADDR would let two programs share a port)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if proto == "udp" and fam == socket.AF_INET:
                    s.setsockopt(socket.IPPROTO_IP, IP_RECVTOS, 1)
                s.bind((self.bind, port))
                if proto == "tcp":
                    s.listen(128)
                s.settimeout(1.0)
            except OSError as e:
                L["error"] = ("permission denied - run as root for ports below 1024"
                              if e.errno == 13 else
                              "port in use by another program" if e.errno == 98 else str(e))
                continue
            L["sock"], L["ok"] = s, True
            target = self._udp_loop if proto == "udp" else self._tcp_loop
            threading.Thread(target=target, args=(L, tls_ctx if tls else None), daemon=True,
                             name="sim-%s-%d" % (proto, port)).start()
        self.event(None, "simulator", "started: %s" % ", ".join(self.services + (
            ["tcp " + ",".join(map(str, self.extra_tcp))] if self.extra_tcp else [])))
        return self

    def stop(self):
        self.running = False
        for L in self.listeners:
            if L["sock"]:
                try:
                    L["sock"].close()
                except OSError:
                    pass
                L["ok"] = False
        self.event(None, "simulator", "stopped")

    def status(self):
        return {"running": self.running, "started": self.started, "services": self.services,
                "bind": self.bind, "domain": self.domain, "dc_name": self.dc_name,
                "answer_ip": self.answer_ip or "auto (this probe's address)",
                "radius": {"secret_set": bool(self.secret), "user": self.r_user or "(any)",
                           "vlan": self.vlan},
                "extra_tcp": self.extra_tcp, "jobs_received": self.jobs_received,
                "listeners": [{k: v for k, v in L.items() if k not in ("sock", "handler")}
                              for L in self.listeners],
                "events": list(self.events)[::-1][:150]}

    def event(self, L, service, detail, peer=None, dscp=None):
        ev = {"ts": time.time(), "service": service, "detail": detail, "peer": peer, "dscp": dscp}
        if L is not None:
            ev["listener"] = "%s/%d" % (L["proto"], L["port"])
            with self.lock:
                L["hits"] += 1
                L["last_peer"], L["last_ts"] = peer, ev["ts"]
        self.events.append(ev)

    # ------------------------------------------------------------- transport loops
    def _udp_loop(self, L, _tls):
        s = L["sock"]
        while self.running:
            try:
                data, anc, _f, peer = s.recvmsg(65535, socket.CMSG_SPACE(4))
            except socket.timeout:
                continue
            except OSError:
                break
            tos = recv_tos(anc)
            dscp = tos >> 2 if tos is not None else None
            try:
                reply, detail = getattr(self, "u_" + L["handler"])(data, peer)
            except Exception as e:  # noqa: BLE001 - malformed input must never kill the loop
                reply, detail = None, "malformed request (%s)" % type(e).__name__
            self.event(L, L["service"], detail, peer[0], dscp)
            if reply:
                try:
                    s.sendto(reply, peer)
                except OSError:
                    pass

    def _tcp_loop(self, L, tls_ctx):
        s = L["sock"]
        while self.running:
            try:
                conn, peer = s.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self.conn_sem.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=self._tcp_conn, args=(L, conn, peer, tls_ctx),
                             daemon=True).start()

    def _tcp_conn(self, L, conn, peer, tls_ctx):
        detail = "connected"
        try:
            conn.settimeout(CONN_TIMEOUT)
            if tls_ctx:
                try:
                    conn = tls_ctx.wrap_socket(conn, server_side=True)
                    detail = "TLS %s handshake" % conn.version()
                except (ssl.SSLError, OSError) as e:
                    detail = "TLS handshake failed (%s)" % (getattr(e, "reason", None) or e)
                    return
            if L["handler"] != "accept":
                detail = getattr(self, "t_" + L["handler"])(conn, peer) or detail
        except (OSError, ValueError, IndexError, struct.error) as e:
            detail = "%s (%s)" % (detail, type(e).__name__)
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self.conn_sem.release()
            self.event(L, L["service"], detail, peer[0])

    # ------------------------------------------------------------- DNS
    def _addr_for(self, peer_ip):
        return self.answer_ip or local_ip_for(peer_ip)

    def dns_answer(self, query, peer_ip):
        qid, flags, qd = struct.unpack_from("!HHH", query)
        if flags & 0x8000 or qd < 1:
            raise ValueError("not a query")
        name, off = _dec_name(query, 12)
        qtype, qclass = struct.unpack_from("!HH", query, off)
        question = query[12:off + 4]
        lname = name.lower().rstrip(".")
        ans, rcode = [], 0
        ptr = b"\xc0\x0c"

        def rr(rtype, rdata, ttl=300):
            ans.append(ptr + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata)
        ip = self._addr_for(peer_ip)
        srv = {"_ldap._tcp": 389, "_kerberos._tcp": 88, "_kerberos._udp": 88, "_kpasswd._tcp": 464,
               "_kpasswd._udp": 464, "_gc._tcp": 3268, "_ldap._tcp.dc._msdcs": 389,
               "_ldap._tcp.pdc._msdcs": 389, "_ldap._tcp.gc._msdcs": 3268,
               "_kerberos._tcp.dc._msdcs": 88}
        if lname.startswith("nxdomain.") or lname.endswith(".invalid"):
            rcode = 3
        elif qtype == 1:
            rr(1, socket.inet_aton(ip) if ":" not in ip else socket.inet_aton("127.0.0.1"))
        elif qtype == 33:
            port = next((p for pre, p in sorted(srv.items(), key=lambda x: -len(x[0]))
                         if lname.startswith(pre + ".")), None)
            if port is None:
                rcode = 3
            else:
                rr(33, struct.pack("!HHH", 0, 100, port) + _enc_name(self.dc_name), 600)
        elif qtype == 15:
            rr(15, struct.pack("!H", 10) + _enc_name("mail." + lname))
        elif qtype == 2:
            rr(2, _enc_name("ns1." + self.domain))
        elif qtype == 6:
            rr(6, _enc_name("ns1." + self.domain) + _enc_name("hostmaster." + self.domain)
               + struct.pack("!IIIII", int(time.time()) // 60, 900, 300, 604800, 60))
        elif qtype == 16:
            txt = b"AST-IP NetProbe service simulator"
            rr(16, bytes([len(txt)]) + txt)
        elif qtype == 12:
            rr(12, _enc_name(self.dc_name))
        # AAAA / CNAME / others: NOERROR, no data
        hdr = struct.pack("!HHHHHH", qid, 0x8400 | (flags & 0x0100) | 0x0080 | rcode, 1,
                          len(ans), 0, 0)
        tname = QTYPE_NAMES.get(qtype, str(qtype))
        return hdr + question + b"".join(ans), "%s %s -> %s" % (
            tname, name, ["NOERROR", "", "", "NXDOMAIN"][rcode] + (
                " (%d answer%s)" % (len(ans), "" if len(ans) == 1 else "s") if not rcode else ""))

    def u_dns_udp(self, data, peer):
        return self.dns_answer(data, peer[0])

    def t_dns_tcp(self, conn, peer):
        last = "connected"
        while True:
            hdr = _recv_n(conn, 2)
            if not hdr:
                return last
            msg = _recv_n(conn, struct.unpack("!H", hdr)[0])
            if not msg:
                return last
            reply, last = self.dns_answer(msg, peer[0])
            conn.sendall(struct.pack("!H", len(reply)) + reply)

    # ------------------------------------------------------------- NTP
    def u_ntp(self, data, peer):
        if len(data) < 48 or data[0] & 7 != 3:
            return None, "ignored non-client NTP packet"
        rx = time.time()
        vn = (data[0] >> 3) & 7 or 4
        out = bytearray(48)
        out[0] = (0 << 6) | (vn << 3) | 4
        out[1], out[2], out[3] = 1, data[2], 0xEC  # stratum 1, client's poll, precision 2^-20
        struct.pack_into("!II", out, 4, 0, 0x0000_0100)
        out[12:16] = b"SIM\0"

        def ts(t):
            return struct.pack("!II", int(t + NTP_DELTA), int((t % 1) * 2 ** 32))
        out[16:24] = ts(rx - 16)
        out[24:32] = data[40:48]
        out[32:40] = ts(rx)
        out[40:48] = ts(time.time())
        return bytes(out), "time served (v%d)" % vn

    # ------------------------------------------------------------- RADIUS
    def _rad_attrs(self, pkt, length):
        attrs, off = [], 20
        while off + 2 <= length:
            t, ln = pkt[off], pkt[off + 1]
            if ln < 2:
                break
            attrs.append((t, pkt[off + 2:off + ln], off))
            off += ln
        return attrs

    def _rad_reply(self, code, ident, req_auth, attrs):
        attrs += bytes([80, 18]) + b"\0" * 16
        hdr = struct.pack("!BBH", code, ident, 20 + len(attrs))
        ma = hmac.new(self.secret, hdr + req_auth + attrs, hashlib.md5).digest()
        attrs = attrs[:-16] + ma
        resp_auth = hashlib.md5(hdr + req_auth + attrs + self.secret).digest()
        return hdr + resp_auth + attrs

    def u_radius_auth(self, pkt, peer):
        if not self.secret:
            return None, "dropped: no shared secret configured on the simulator"
        code, ident, length = struct.unpack_from("!BBH", pkt)
        if length > len(pkt) or length < 20:
            return None, "dropped: bad length"
        req_auth = pkt[4:20]
        attrs = self._rad_attrs(pkt, length)
        ma = next((a for a in attrs if a[0] == 80), None)
        if ma:
            chk = bytearray(pkt[:length])
            chk[ma[2] + 2:ma[2] + 18] = b"\0" * 16
            if not hmac.compare_digest(hmac.new(self.secret, bytes(chk), hashlib.md5).digest(), ma[1]):
                return None, "dropped: Message-Authenticator invalid (shared secret mismatch)"
        elif code == 12:
            return None, "dropped: Status-Server without Message-Authenticator"
        if code == 12:
            return self._rad_reply(2, ident, req_auth, _ra(18, "AST-IP NetProbe simulator alive")), \
                "Status-Server -> Access-Accept"
        if code != 1:
            return None, "ignored RADIUS code %d" % code
        get = {t: v for t, v, _o in attrs}
        user = get.get(1, b"").decode("utf-8", "replace")
        svc_type = struct.unpack("!I", get[6])[0] if len(get.get(6, b"")) == 4 else None
        if svc_type == 10:
            accept, how = True, "MAB %s" % (get.get(31, b"").decode("ascii", "replace") or user)
        else:
            pw = _pap_reveal(get.get(2, b""), self.secret, req_auth)
            if self.r_user:
                accept = hmac.compare_digest(user.encode(), self.r_user.encode()) and \
                    hmac.compare_digest(pw, self.r_pass.encode())
            else:
                accept = True
            how = "PAP user %s" % user
        if not accept:
            return self._rad_reply(3, ident, req_auth, _ra(18, "Rejected by NetProbe simulator")), \
                "%s -> Access-Reject (wrong user or password)" % how
        out = _ra(18, "Accepted by AST-IP NetProbe simulator") + _ra(25, "NETPROBE-SIM") + \
            _ra(27, 3600) + _vsa(9, 1, "profile-name=NetProbe-Simulator")
        if self.vlan:
            out += _ra(64, 13) + _ra(65, 6) + _ra(81, self.vlan)
        return self._rad_reply(2, ident, req_auth, out), "%s -> Access-Accept%s" % (
            how, " VLAN %s" % self.vlan if self.vlan else "")

    def u_radius_acct(self, pkt, peer):
        if not self.secret:
            return None, "dropped: no shared secret configured on the simulator"
        code, ident, length = struct.unpack_from("!BBH", pkt)
        if code != 4 or length > len(pkt):
            return None, "ignored RADIUS code %d on accounting port" % code
        expect = hashlib.md5(pkt[:4] + b"\0" * 16 + pkt[20:length] + self.secret).digest()
        if not hmac.compare_digest(expect, pkt[4:20]):
            return None, "dropped: Accounting authenticator invalid (shared secret mismatch)"
        attrs = b""
        hdr = struct.pack("!BBH", 5, ident, 20)
        return hdr + hashlib.md5(hdr + pkt[4:20] + attrs + self.secret).digest(), \
            "Accounting-Request -> Accounting-Response"

    # ------------------------------------------------------------- printing
    def t_jetdirect(self, conn, peer):
        buf, total = b"", 0
        conn.settimeout(3)
        answered = False
        while True:
            try:
                d = conn.recv(65536)
            except socket.timeout:
                break
            if not d:
                break
            total += len(d)
            if total > MAX_BODY:
                break
            if len(buf) < 4096:
                buf += d
                out = b""
                if not answered and b"@PJL INFO STATUS" in buf:
                    out += b'@PJL INFO STATUS\r\nCODE=10001\r\nDISPLAY="Ready"\r\nONLINE=TRUE\r\n\x0c'
                if not answered and b"@PJL INFO ID" in buf:
                    out += b'@PJL INFO ID\r\n"AST-IP NetProbe Simulated Printer"\r\n\x0c'
                if out:
                    conn.sendall(out)
                    answered = True
        if total and not answered:
            self.jobs_received += 1
            return "raw print job received, %d bytes (discarded)" % total
        return "PJL status answered" if answered else "connected"

    def t_lpd(self, conn, peer):
        line = _recv_line(conn)
        if not line:
            return "connected"
        cmd, queue = line[0], line[1:].split(b" ")[0].decode("latin1", "replace")
        if cmd in (3, 4):
            conn.sendall(("NetProbe simulated printer: queue '%s' is ready\nno entries\n" % queue).encode())
            return "LPD queue state '%s'" % queue
        if cmd == 2:
            conn.sendall(b"\0")
            total = 0
            while True:
                sub = _recv_line(conn)
                if not sub or sub[0] not in (2, 3):
                    break
                n = int(sub[1:].split(b" ")[0] or b"0")
                conn.sendall(b"\0")
                if n > MAX_BODY or _recv_n(conn, n + 1) is None:
                    break
                total += n
                conn.sendall(b"\0")
            self.jobs_received += 1
            return "LPD job for '%s' received, %d bytes (discarded)" % (queue, total)
        conn.sendall(b"\1")
        return "LPD command %d not supported" % cmd

    def t_ipp(self, conn, peer):
        method, path, _h, body = _http_read(conn)
        if method != "POST":
            _http_send(conn, 200, "text/html", _page("Simulated IPP printer", path), method == "HEAD")
            return "HTTP %s %s" % (method, path)
        if len(body) < 8:
            _http_send(conn, 400, "text/plain", b"bad IPP request")
            return "bad IPP request"
        ver, op, rid = struct.unpack_from("!HHI", body)
        host = local_ip_for(peer[0])
        ops = _ipp_attr(0x47, "attributes-charset", "utf-8") + \
            _ipp_attr(0x48, "attributes-natural-language", "en-us")
        if op == 0x000B:
            pa = (_ipp_attr(0x45, "printer-uri-supported", "ipp://%s:631%s" % (host, path))
                  + _ipp_attr(0x42, "printer-name", "netprobe-sim")
                  + _ipp_attr(0x41, "printer-make-and-model", "AST-IP NetProbe Simulated Printer")
                  + _ipp_attr(0x41, "printer-info", "AST-IP NetProbe service simulator")
                  + _ipp_attr(0x41, "printer-location", "NetProbe probe %s" % socket.gethostname())
                  + _ipp_attr(0x23, "printer-state", 3)
                  + _ipp_attr(0x44, "printer-state-reasons", "none")
                  + _ipp_attr(0x22, "printer-is-accepting-jobs", True)
                  + _ipp_attr(0x21, "queued-job-count", 0)
                  + _ipp_attr(0x41, "printer-firmware-string-version", "NetProbe %s" % __version__))
            resp = struct.pack("!HHI", 0x0200, 0, rid) + b"\x01" + ops + b"\x04" + pa + b"\x03"
            detail = "IPP Get-Printer-Attributes %s" % path
        elif op in (0x0002, 0x0004):
            self.jobs_received += op == 2
            ja = _ipp_attr(0x21, "job-id", self.jobs_received) + _ipp_attr(0x23, "job-state", 9) \
                if op == 2 else b""
            resp = struct.pack("!HHI", 0x0200, 0, rid) + b"\x01" + ops + \
                (b"\x02" + ja if ja else b"") + b"\x03"
            detail = "IPP %s, %d bytes (discarded)" % (
                "Print-Job" if op == 2 else "Validate-Job", len(body))
        else:
            resp = struct.pack("!HHI", 0x0200, 0x0501, rid) + b"\x01" + ops + b"\x03"
            detail = "IPP operation 0x%04x not supported" % op
        _http_send(conn, 200, "application/ipp", resp)
        return detail

    # ------------------------------------------------------------- LDAP / CLDAP
    def root_dse(self):
        dn = ",".join("DC=" + p for p in self.domain.split("."))
        site = "CN=Default-First-Site-Name,CN=Sites,CN=Configuration," + dn
        return [
            ("dnsHostName", [self.dc_name]), ("defaultNamingContext", [dn]),
            ("rootDomainNamingContext", [dn]),
            ("serverName", ["CN=SIM-DC1,CN=Servers,%s" % site]),
            ("domainFunctionality", ["7"]), ("forestFunctionality", ["7"]),
            ("domainControllerFunctionality", ["7"]), ("currentTime", [_now_iso()]),
            ("isGlobalCatalogReady", ["TRUE"]), ("isSynchronized", ["TRUE"]),
            ("supportedLDAPVersion", ["3", "2"]),
            ("ldapServiceName", ["%s:sim-dc1$@%s" % (self.domain, self.domain.upper())]),
            ("supportedSASLMechanisms", ["GSSAPI", "GSS-SPNEGO", "EXTERNAL", "DIGEST-MD5"]),
        ]

    def ldap_respond(self, msg):
        """One LDAPMessage in -> (reply bytes or None, detail, close?)."""
        _t, inner, _ = _ber_read(msg, 0)  # LDAPMessage ::= SEQUENCE { messageID, protocolOp }
        _t, mid_raw, o = _ber_read(inner, 0)
        mid = int.from_bytes(mid_raw, "big")
        op, _body, _ = _ber_read(inner, o)
        if op == 0x63:
            attrs = b"".join(_ber(0x30, _ber(0x04, k.encode()) + _ber(0x31, b"".join(
                _ber(0x04, v.encode()) for v in vs))) for k, vs in self.root_dse())
            entry = _ber(0x30, _ber_int(0x02, mid) + _ber(0x64, _ber(0x04, b"") + _ber(0x30, attrs)))
            done = _ber(0x30, _ber_int(0x02, mid) + _ber(0x65, _ber_int(0x0A, 0) + _ber(0x04, b"")
                                                         + _ber(0x04, b"")))
            return entry + done, "rootDSE search answered", False
        if op == 0x60:
            return _ber(0x30, _ber_int(0x02, mid) + _ber(0x61, _ber_int(0x0A, 0) + _ber(0x04, b"")
                                                         + _ber(0x04, b""))), "bind accepted", False
        if op == 0x42:
            return None, "unbind", True
        return None, "LDAP operation 0x%02x ignored" % op, False

    def t_ldap(self, conn, peer):
        last, buf = "connected", b""
        while True:
            d = conn.recv(65536)
            if not d:
                return last
            buf += d
            if len(buf) > 1024 * 1024:
                return last + " (request too large)"
            while buf:
                try:
                    _tag, _content, nxt = _ber_read(buf, 0)
                except IndexError:
                    break
                if nxt > len(buf):
                    break
                msg, buf = buf[:nxt], buf[nxt:]
                reply, last, close = self.ldap_respond(msg)
                if reply:
                    conn.sendall(reply)
                if close:
                    return last

    def u_cldap(self, data, peer):
        reply, detail, _ = self.ldap_respond(data)
        return reply, "CLDAP " + detail

    def u_count(self, data, peer):
        return None, "%d-byte datagram received" % len(data)

    # ------------------------------------------------------------- HTTP(S)
    def t_http(self, conn, peer):
        method, path, _h, _body = _http_read(conn)
        code, delay = 200, 0
        m = re.match(r"^/status/(\d{3})\b", path)
        if m and 100 <= int(m.group(1)) <= 599:
            code = int(m.group(1))
        m = re.match(r"^/delay/(\d+)\b", path)
        if m:
            delay = min(int(m.group(1)), 10000) / 1000.0
            time.sleep(delay)
        _http_send(conn, code, "text/html; charset=utf-8",
                   _page("AST-IP NetProbe service simulator", path), method == "HEAD")
        return "%s %s -> %d%s" % (method, path[:80], code, " after %d ms" % (delay * 1000) if delay else "")


# ----------------------------------------------------------------- helpers
def _ra(t, v):
    if isinstance(v, int):
        v = struct.pack("!I", v)
    elif isinstance(v, str):
        v = v.encode()
    return bytes([t, len(v) + 2]) + v


def _vsa(vendor, vtype, s):
    sub = bytes([vtype, len(s) + 2]) + s.encode()
    return _ra(26, struct.pack("!I", vendor) + sub)


def _pap_reveal(hidden, secret, authenticator):
    out, last = b"", authenticator
    for i in range(0, len(hidden), 16):
        block = hidden[i:i + 16]
        key = hashlib.md5(secret + last).digest()
        out += bytes(a ^ b for a, b in zip(block, key))
        last = block
    return out.rstrip(b"\0")


def _ipp_attr(tag, name, value):
    if isinstance(value, bool):
        v = b"\x01" if value else b"\x00"
    elif isinstance(value, int):
        v = struct.pack("!i", value)
    else:
        v = value.encode()
    return bytes([tag]) + struct.pack("!H", len(name)) + name.encode() + struct.pack("!H", len(v)) + v


def _recv_n(conn, n):
    b = b""
    while len(b) < n:
        d = conn.recv(min(n - len(b), 65536))
        if not d:
            return None if len(b) < n else b
        b += d
    return b


def _recv_line(conn, limit=1024):
    b = b""
    while not b.endswith(b"\n") and len(b) < limit:
        d = conn.recv(1)
        if not d:
            break
        b += d
    return b.rstrip(b"\n")


def _http_read(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        d = conn.recv(8192)
        if not d:
            break
        data += d
        if len(data) > 64 * 1024:
            raise ValueError("header too large")
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 2:
        raise ValueError("bad request line")
    method, path = parts[0].upper(), parts[1]
    headers = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        headers[k.strip().lower()] = v.strip()
    if headers.get("expect", "").lower() == "100-continue":
        conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
    if "chunked" in headers.get("transfer-encoding", "").lower():
        raw, body = body, b""
        while True:
            while b"\r\n" not in raw:
                d = conn.recv(65536)
                if not d:
                    return method, path, headers, body
                raw += d
            ln, _, raw = raw.partition(b"\r\n")
            n = int(ln.split(b";")[0] or b"0", 16)
            if n == 0 or len(body) + n > MAX_BODY:
                break
            while len(raw) < n + 2:
                d = conn.recv(65536)
                if not d:
                    break
                raw += d
            body += raw[:n]
            raw = raw[n + 2:]
    else:
        n = min(int(headers.get("content-length", "0") or 0), MAX_BODY)
        while len(body) < n:
            d = conn.recv(min(65536, n - len(body)))
            if not d:
                break
            body += d
    return method, path, headers, body


def _http_send(conn, code, ctype, body, head_only=False):
    reason = {200: "OK", 400: "Bad Request", 404: "Not Found", 500: "Internal Server Error",
              503: "Service Unavailable"}.get(code, "Status")
    hdr = ("HTTP/1.1 %d %s\r\nServer: AST-IP NetProbe simulator\r\nContent-Type: %s\r\n"
           "Content-Length: %d\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
           % (code, reason, ctype, len(body))).encode()
    conn.sendall(hdr + (b"" if head_only else body))


def _page(title, path):
    return ("<!doctype html><html><head><meta charset='utf-8'><title>%s</title></head><body>"
            "<h1>%s</h1><p>This response comes from the AST-IP NetProbe service simulator on %s "
            "(path %s).</p><p>Try /status/503 for another status code or /delay/1500 for a slow "
            "reply.</p><p>&copy; 2026 AST-IP Solutions Inc. All rights reserved.</p></body></html>"
            % (title, title, socket.gethostname(),
               path.replace("&", "&amp;").replace("<", "&lt;")[:200])).encode()


def parse_config(p):
    """Validate a start request (portal or CLI) -> kwargs for Simulator."""
    from .services import parse_ports
    services = [s for s in (p.get("services") or []) if s in SERVICES]
    extra = parse_ports(p.get("extra_tcp") or "")[:64] if p.get("extra_tcp") else []
    if extra and "tcp" not in services:
        services.append("tcp")
    if not services:
        raise ValueError("choose at least one service to simulate")
    domain = (p.get("domain") or "netprobe.test").strip().lower().strip(".")
    if not DOMAIN_RE.match(domain):
        raise ValueError("invalid domain name")
    bind = (p.get("bind") or "0.0.0.0").strip()
    answer_ip = (p.get("answer_ip") or "").strip()
    for v in (bind, answer_ip):
        if v:
            ipaddress.ip_address(v)
    if answer_ip and ":" in answer_ip:
        raise ValueError("answer IP must be IPv4")
    vlan = str(p.get("vlan") or "").strip()
    if vlan and not re.match(r"^[A-Za-z0-9_.-]{1,32}$", vlan):
        raise ValueError("invalid VLAN (number or name)")
    secret = p.get("radius_secret") or ""
    if "radius" in services and not secret:
        raise ValueError("a RADIUS shared secret is required to simulate RADIUS")
    return dict(services=services, bind=bind, domain=domain, answer_ip=answer_ip,
                radius_secret=secret, radius_user=(p.get("radius_user") or "").strip(),
                radius_password=p.get("radius_password") or "", vlan=vlan,
                extra_tcp=[x for x in extra])
