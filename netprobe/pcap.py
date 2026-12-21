# Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved.
# Proprietary and confidential. Unauthorized copying, distribution or use is prohibited.
"""PCAP analyzer: break a capture down, map the network it shows and point at likely problems.

Reads classic pcap (usec/nsec, either byte order), pcapng and gzip-compressed captures with the
standard library only, streaming packet by packet. Link types: Ethernet (with 802.1Q/QinQ), Linux
cooked v1/v2, raw IP and BSD loopback.

What it produces
  * overview, protocol/application mix, DSCP mix, traffic timeline, top talkers, conversations
  * a network map: hosts placed by hop distance from the capture point (estimated from each
    sender's IP TTL), routers inferred from MAC addresses that front many IPs, edges by traffic
  * problems with severity, evidence and advice: TCP retransmissions, resets, unanswered or
    refused connections, zero windows, slow handshakes, small MSS, DNS errors/timeouts/slowness,
    ICMP unreachable / fragmentation-needed / TTL exceeded / redirects, ARP duplicate IPs and
    unanswered ARP, broadcast/multicast share, IP fragmentation, unmarked voice (RTP/SIP), old
    TLS versions and cleartext protocols.

The capture file itself is never stored: only the analysis is kept.
"""
import collections
import gzip
import ipaddress
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import time

from .services import _dec_name

MAX_FLOWS = 200000
RTP_PT = {0, 3, 4, 8, 9, 18} | set(range(96, 128))
APP_PORTS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3", 123: "NTP", 135: "MS-RPC", 137: "NetBIOS",
    138: "NetBIOS", 139: "NetBIOS/SMB", 143: "IMAP", 161: "SNMP", 162: "SNMP-trap", 179: "BGP",
    389: "LDAP", 443: "HTTPS/TLS", 445: "SMB", 464: "Kerberos", 465: "SMTPS", 500: "IKE/IPsec",
    514: "Syslog", 515: "LPD", 520: "RIP", 546: "DHCPv6", 547: "DHCPv6", 587: "SMTP",
    631: "IPP", 636: "LDAPS", 853: "DNS-over-TLS", 993: "IMAPS", 995: "POP3S", 1645: "RADIUS",
    1646: "RADIUS-acct", 1812: "RADIUS", 1813: "RADIUS-acct", 1900: "SSDP", 2049: "NFS",
    3268: "LDAP-GC", 3269: "LDAP-GC-TLS", 3389: "RDP", 3478: "STUN/TURN", 4500: "IPsec-NAT-T",
    5060: "SIP", 5061: "SIP-TLS", 5201: "iperf3", 5210: "NetProbe", 5353: "mDNS", 5355: "LLMNR",
    5985: "WinRM", 5986: "WinRM", 8080: "HTTP-alt", 8443: "HTTPS-alt", 9100: "JetDirect",
    9389: "AD-WS",
}
CLEARTEXT = {21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP", 69: "TFTP"}
ICMP_UNREACH = {0: "network unreachable", 1: "host unreachable", 2: "protocol unreachable",
                3: "port unreachable", 4: "fragmentation needed (DF set)", 9: "network prohibited",
                10: "host prohibited", 13: "administratively prohibited"}
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
TLS_VER = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2",
           0x0304: "TLS 1.3"}
LINKTYPES = {0: "BSD loopback", 1: "Ethernet", 12: "Raw IP", 101: "Raw IP", 113: "Linux cooked",
             228: "Raw IPv4", 229: "Raw IPv6", 276: "Linux cooked v2"}


# ----------------------------------------------------------------- readers
def _open(path):
    with open(path, "rb") as f:
        head = f.read(2)
    return gzip.open(path, "rb") if head == b"\x1f\x8b" else open(path, "rb")


def iter_packets(path):
    """Yield (timestamp, linktype, frame bytes, original length)."""
    f = _open(path)
    try:
        magic = f.read(4)
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from _pcapng(f, magic)
            return
        table = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
                 b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
        if magic not in table:
            raise ValueError("not a pcap/pcapng file (unknown magic %s)" % magic.hex())
        e, res = table[magic]
        hdr = f.read(20)
        linktype = struct.unpack(e + "HHiIII", hdr)[5] & 0x0FFFFFFF
        rec = struct.Struct(e + "IIII")
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, frac, incl, orig = rec.unpack(h)
            if incl > 262144:
                raise ValueError("corrupt capture (record length %d)" % incl)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield sec + frac * res, linktype, data, orig
    finally:
        f.close()


def _pcapng(f, first):
    e, ifaces = "<", []
    buf = first
    while True:
        if buf is None:
            buf = f.read(4)
        if len(buf) < 4:
            return
        raw_len = f.read(4)
        if len(raw_len) < 4:
            return
        if buf == b"\x0a\x0d\x0d\x0a":
            bom = f.read(4)
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(e + "I", raw_len)[0]
            f.read(blen - 12)
            ifaces = []
            buf = None
            continue
        btype = struct.unpack(e + "I", buf)[0]
        blen = struct.unpack(e + "I", raw_len)[0]
        if blen < 12 or blen > 16 * 1024 * 1024:
            raise ValueError("corrupt pcapng block")
        body = f.read(blen - 8)
        buf = None
        if len(body) < blen - 8:
            return
        body = body[:-4]
        if btype == 1:  # interface description
            lt = struct.unpack_from(e + "H", body)[0]
            res, off = 1e-6, 8
            while off + 4 <= len(body):
                code, ln = struct.unpack_from(e + "HH", body, off)
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    v = body[off + 4]
                    res = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                off += 4 + ln + (-ln % 4)
            ifaces.append((lt, res))
        elif btype == 6 and len(body) >= 20:  # enhanced packet
            iid, hi, lo, cap, orig = struct.unpack_from(e + "IIIII", body)
            lt, res = ifaces[iid] if iid < len(ifaces) else (1, 1e-6)
            yield ((hi << 32) | lo) * res, lt, body[20:20 + cap], orig
        elif btype == 3 and len(body) >= 4:  # simple packet
            orig = struct.unpack_from(e + "I", body)[0]
            lt = ifaces[0][0] if ifaces else 1
            yield None, lt, body[4:4 + orig], orig
        elif btype == 2 and len(body) >= 20:  # obsolete packet block
            iid, _drops, hi, lo, cap, orig = struct.unpack_from(e + "HHIIII", body)
            lt, res = ifaces[iid] if iid < len(ifaces) else (1, 1e-6)
            yield ((hi << 32) | lo) * res, lt, body[20:20 + cap], orig


# ----------------------------------------------------------------- analyzer
def _ipstr(b):
    return socket.inet_ntoa(b) if len(b) == 4 else socket.inet_ntop(socket.AF_INET6, b)


def _mac(b):
    return ":".join("%02x" % x for x in b)


def _ip_class(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "other"
    if a.is_multicast:
        return "multicast"
    if a.is_loopback or a.is_link_local:
        return "local"
    if ip.endswith(".255") or ip == "255.255.255.255":
        return "broadcast"
    return "private" if a.is_private else "public"


def _initial_ttl(ttl):
    for t in (32, 64, 128, 255):
        if ttl <= t:
            return t
    return 255


def _app(proto, sport, dport):
    if proto in ("TCP", "UDP"):
        lo, hi = sorted((sport, dport))
        return APP_PORTS.get(lo) or APP_PORTS.get(hi) or "%s other" % proto
    return proto


class Analyzer:
    def __init__(self):
        self.n = self.bytes = 0
        self.t0 = self.t1 = None
        self.linktypes = collections.Counter()
        self.l3 = collections.Counter()
        self.apps = {}
        self.dscp = collections.Counter()
        self.dscp_bytes = collections.Counter()
        self.timeline = collections.Counter()
        self.timeline_pk = collections.Counter()
        self.hosts = {}
        self.convs = {}
        self.flows = {}
        self.syns = {}
        self.dns_q = {}
        self.dns = {"queries": 0, "responses": 0, "rcodes": collections.Counter(), "lat": [],
                    "fail_names": collections.Counter(), "slow": [], "names": collections.Counter()}
        self.icmp = collections.Counter()
        self.icmp_ev = collections.defaultdict(list)
        self.arp_ip_macs = collections.defaultdict(set)
        self.arp_req = collections.Counter()
        self.arp_rep = set()
        self.garp = collections.Counter()
        self.bcast = self.mcast = 0
        self.frags = 0
        self.frag_hosts = collections.Counter()
        self.mac_ips = collections.defaultdict(set)
        self.tls = collections.Counter()
        self.tls_old = collections.Counter()
        self.sni = collections.Counter()
        self.http_hosts = collections.Counter()
        self.cleartext = collections.Counter()
        self.small_mss = collections.Counter()
        self.rtp = collections.defaultdict(lambda: {"pk": 0, "dscp": collections.Counter(), "rtp": 0})
        self.sip_dscp = collections.Counter()
        self.non_ip = collections.Counter()
        self.truncated = 0
        self.flow_overflow = False

    # ------------------------------------------------------------- per packet
    def add(self, ts, lt, data, orig):
        self.n += 1
        self.bytes += orig
        if orig > len(data):
            self.truncated += 1
        if ts is not None:
            self.t0 = ts if self.t0 is None else min(self.t0, ts)
            self.t1 = ts if self.t1 is None else max(self.t1, ts)
            sec = int(ts)
            self.timeline[sec] += orig
            self.timeline_pk[sec] += 1
        self.linktypes[lt] += 1
        src_mac = None
        try:
            if lt == 1:
                if len(data) < 14:
                    return
                dst_mac, src_mac = data[0:6], data[6:12]
                et, off = struct.unpack_from("!H", data, 12)[0], 14
                while et in (0x8100, 0x88A8, 0x9100) and len(data) >= off + 4:
                    et, off = struct.unpack_from("!H", data, off + 2)[0], off + 4
                if dst_mac == b"\xff" * 6:
                    self.bcast += 1
                elif dst_mac[0] & 1:
                    self.mcast += 1
                if et < 0x0600:
                    self.non_ip["802.3/LLC (STP, CDP, LLDP...)"] += 1
                    return
                payload = data[off:]
            elif lt == 113:
                et, payload = struct.unpack_from("!H", data, 14)[0], data[16:]
            elif lt == 276:
                et, payload = struct.unpack_from("!H", data, 0)[0], data[20:]
            elif lt in (12, 101, 228, 229):
                payload = data
                et = 0x0800 if data and data[0] >> 4 == 4 else 0x86DD
            elif lt == 0:
                fam = struct.unpack_from("<I", data)[0]
                payload = data[4:]
                et = 0x0800 if fam == 2 else 0x86DD
            else:
                self.non_ip["linktype %d" % lt] += 1
                return
            if et == 0x0806:
                self._arp(payload)
            elif et == 0x0800:
                self._ipv4(payload, orig, ts, src_mac)
            elif et == 0x86DD:
                self._ipv6(payload, orig, ts, src_mac)
            elif et == 0x88CC:
                self.non_ip["LLDP"] += 1
            else:
                self.non_ip["ethertype 0x%04x" % et] += 1
        except (struct.error, IndexError, ValueError):
            self.non_ip["malformed"] += 1

    def _host(self, ip, ttl=None, mac=None, sent=0, rcvd=0):
        h = self.hosts.get(ip)
        if h is None:
            h = self.hosts[ip] = {"ip": ip, "sent": 0, "rcvd": 0, "pk_out": 0, "pk_in": 0,
                                  "ttls": collections.Counter(), "macs": set(),
                                  "apps": collections.Counter(), "issues": collections.Counter()}
        if sent:
            h["sent"] += sent
            h["pk_out"] += 1
            if ttl is not None:
                h["ttls"][ttl] += 1
            if mac is not None:
                h["macs"].add(mac)
        if rcvd:
            h["rcvd"] += rcvd
            h["pk_in"] += 1
        return h

    def _ipv4(self, p, orig, ts, src_mac):
        if len(p) < 20:
            return
        ihl = (p[0] & 0x0F) * 4
        tos, _tl, _id, frag, ttl, proto = struct.unpack_from("!BHHHBB", p, 1)
        src, dst = _ipstr(p[12:16]), _ipstr(p[16:20])
        if frag & 0x3FFF:  # MF set or offset > 0
            self.frags += 1
            self.frag_hosts[src] += 1
            if frag & 0x1FFF:
                self.l3["IPv4 fragment"] += 1
                return
        self.l3["IPv4"] += 1
        self._l4(proto, p[ihl:], src, dst, tos >> 2, ttl, orig, ts, src_mac, 4)

    def _ipv6(self, p, orig, ts, src_mac):
        if len(p) < 40:
            return
        tc = ((p[0] & 0x0F) << 4) | (p[1] >> 4)
        nxt, hop = p[6], p[7]
        src, dst = _ipstr(p[8:24]), _ipstr(p[24:40])
        off = 40
        while nxt in (0, 43, 60, 44) and len(p) >= off + 8:
            if nxt == 44:
                self.frags += 1
                self.frag_hosts[src] += 1
                nxt, off = p[off], off + 8
                continue
            nxt, off = p[off], off + (p[off + 1] + 1) * 8
        self.l3["IPv6"] += 1
        self._l4(nxt, p[off:], src, dst, tc >> 2, hop, orig, ts, src_mac, 6)

    def _l4(self, proto, seg, src, dst, dscp, ttl, orig, ts, src_mac, ver):
        sport = dport = 0
        if proto == 6 and len(seg) >= 20:
            pname = "TCP"
            sport, dport = struct.unpack_from("!HH", seg)
        elif proto == 17 and len(seg) >= 8:
            pname = "UDP"
            sport, dport = struct.unpack_from("!HH", seg)
        elif proto in (1, 58):
            pname = "ICMP" if proto == 1 else "ICMPv6"
        else:
            pname = {2: "IGMP", 47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF", 112: "VRRP",
                     132: "SCTP"}.get(proto, "IP proto %d" % proto)
        app = _app(pname, sport, dport)
        a = self.apps.setdefault(app, [0, 0])
        a[0] += 1
        a[1] += orig
        self.dscp[dscp] += 1
        self.dscp_bytes[dscp] += orig
        hs = self._host(src, ttl, _mac(src_mac) if src_mac else None, sent=orig)
        self._host(dst, rcvd=orig)
        hs["apps"][app] += 1
        if src_mac:
            self.mac_ips[_mac(src_mac)].add(src)
        ck = (src, dst, pname, sport, dport) if (src, sport) <= (dst, dport) else (dst, src, pname, dport, sport)
        c = self.convs.get(ck)
        if c is None:
            if len(self.convs) >= MAX_FLOWS:
                self.flow_overflow = True
                return
            c = self.convs[ck] = {"a": ck[0], "b": ck[1], "proto": pname, "a_port": ck[3],
                                  "b_port": ck[4], "app": app, "packets": 0, "bytes": 0,
                                  "first": ts, "last": ts, "dscp": collections.Counter(),
                                  "retrans": 0, "rst": 0, "zero_win": 0, "issues": []}
        c["packets"] += 1
        c["bytes"] += orig
        c["last"] = ts if ts is not None else c["last"]
        c["dscp"][dscp] += 1
        if pname == "TCP":
            self._tcp(seg, src, dst, sport, dport, ts, c)
        elif pname == "UDP":
            self._udp(seg[8:], src, dst, sport, dport, ts, dscp)
        elif pname in ("ICMP", "ICMPv6"):
            self._icmp(seg, src, dst, proto, ts)

    # ------------------------------------------------------------- TCP
    def _tcp(self, seg, src, dst, sport, dport, ts, conv):
        seq, ack = struct.unpack_from("!II", seg, 4)
        doff = (seg[12] >> 4) * 4
        flags = seg[13]
        win = struct.unpack_from("!H", seg, 14)[0]
        plen = max(0, len(seg) - doff)
        syn, ackf, rst, fin = flags & 2, flags & 16, flags & 4, flags & 1
        key = (src, sport, dst, dport)
        rkey = (dst, dport, src, sport)
        if syn and not ackf:
            self.syns.setdefault(key, {"t": ts, "answered": False, "refused": False, "rtt": None,
                                       "count": 0})
            self.syns[key]["count"] += 1
            opt = seg[20:doff]
            i = 0
            while i < len(opt):
                k = opt[i]
                if k == 0:
                    break
                if k == 1:
                    i += 1
                    continue
                if i + 1 >= len(opt) or opt[i + 1] < 2:
                    break
                if k == 2 and opt[i + 1] == 4:
                    mss = struct.unpack_from("!H", opt, i + 2)[0]
                    if mss < 1300:
                        self.small_mss[(src, mss)] += 1
                i += opt[i + 1]
        elif syn and ackf and rkey in self.syns:
            s = self.syns[rkey]
            if not s["answered"] and ts is not None and s["t"] is not None:
                s["rtt"] = (ts - s["t"]) * 1000
            s["answered"] = True
        if rst:
            conv["rst"] += 1
            if rkey in self.syns and not self.syns[rkey]["answered"]:
                self.syns[rkey]["refused"] = True
        if win == 0 and not rst and not syn:
            conv["zero_win"] += 1
        f = self.flows.get(key)
        if f is None:
            if len(self.flows) >= MAX_FLOWS:
                return
            f = self.flows[key] = {"max_end": None, "last_ack": None, "dup": 0, "dup3": 0, "data": 0}
        if plen > 0:
            f["data"] += 1
            end = (seq + plen) & 0xFFFFFFFF
            if f["max_end"] is not None:
                behind = (f["max_end"] - end) & 0xFFFFFFFF
                keepalive = plen <= 1 and ((f["max_end"] - seq) & 0xFFFFFFFF) == 1
                if 0 <= behind < 0x7FFFFFFF and not keepalive:
                    conv["retrans"] += 1
                else:
                    f["max_end"] = end
            else:
                f["max_end"] = end
            if conv["app"] == "HTTPS/TLS" or plen > 5 and seg[doff] == 0x16:
                self._tls(seg[doff:], src, dst)
            if seg[doff:doff + 4] in (b"GET ", b"POST", b"PUT ", b"HEAD"):
                m = re.search(rb"\r\nHost: *([^\r\n:]+)", seg[doff:doff + 2048], re.I)
                if m:
                    self.http_hosts[m.group(1).decode("latin1")[:80]] += 1
            port = min(sport, dport)
            if port in CLEARTEXT:
                self.cleartext[(CLEARTEXT[port], dst if sport > dport else src)] += 1
        elif ackf and not syn and not fin and not rst:
            if f["last_ack"] == ack:
                f["dup"] += 1
                if f["dup"] == 3:
                    f["dup3"] += 1
            else:
                f["last_ack"], f["dup"] = ack, 0

    def _tls(self, p, src, dst):
        if len(p) < 11 or p[0] != 0x16:
            return
        hs = p[5]
        if hs not in (1, 2):
            return
        ver = struct.unpack_from("!H", p, 9)[0]
        off = 11 + 32
        if off >= len(p):
            return
        sid = p[off]
        off += 1 + sid
        if hs == 1:
            cs = struct.unpack_from("!H", p, off)[0]
            off += 2 + cs
            off += 1 + p[off]
        else:
            off += 3
        if off + 2 > len(p):
            return
        ext_end = min(len(p), off + 2 + struct.unpack_from("!H", p, off)[0])
        off += 2
        while off + 4 <= ext_end:
            et, el = struct.unpack_from("!HH", p, off)
            v = p[off + 4:off + 4 + el]
            if hs == 1 and et == 0 and len(v) > 5:
                n = struct.unpack_from("!H", v, 3)[0]
                self.sni[v[5:5 + n].decode("ascii", "replace")] += 1
            if hs == 2 and et == 43 and len(v) >= 2:
                ver = struct.unpack_from("!H", v)[0]
            off += 4 + el
        if hs == 2:
            name = TLS_VER.get(ver, "0x%04x" % ver)
            self.tls[name] += 1
            if ver < 0x0303:
                self.tls_old[(name, src)] += 1

    # ------------------------------------------------------------- UDP / DNS / RTP
    def _udp(self, pl, src, dst, sport, dport, ts, dscp):
        if 53 in (sport, dport) and len(pl) >= 12:
            qid, flags = struct.unpack_from("!HH", pl)
            name = None
            try:
                if struct.unpack_from("!H", pl, 4)[0]:
                    name = _dec_name(pl, 12)[0]
            except (IndexError, ValueError, struct.error):
                pass
            if not flags & 0x8000:
                self.dns["queries"] += 1
                if name:
                    self.dns["names"][name] += 1
                self.dns_q[(src, sport, dst, qid)] = (ts, name)
            else:
                self.dns["responses"] += 1
                rc = flags & 0xF
                self.dns["rcodes"][DNS_RCODES.get(rc, str(rc))] += 1
                q = self.dns_q.pop((dst, dport, src, qid), None)
                if rc in (2, 3, 5) and name:
                    self.dns["fail_names"][(name, DNS_RCODES.get(rc, str(rc)), src)] += 1
                if q and ts is not None and q[0] is not None:
                    ms = (ts - q[0]) * 1000
                    self.dns["lat"].append(ms)
                    if ms > 250:
                        self.dns["slow"].append((round(ms, 1), name, src))
            return
        if 5060 in (sport, dport):
            self.sip_dscp[dscp] += 1
            return
        if (sport >= 1024 and dport >= 1024 and len(pl) >= 12 and pl[0] >> 6 == 2
                and (pl[1] & 0x7F) in RTP_PT):
            r = self.rtp[(src, sport, dst, dport)]
            r["pk"] += 1
            r["rtp"] += 1
            r["dscp"][dscp] += 1

    # ------------------------------------------------------------- ICMP
    def _icmp(self, seg, src, dst, proto, ts):
        if len(seg) < 4:
            return
        t, code = seg[0], seg[1]
        inner = ""
        if len(seg) >= 28 and proto == 1 and t in (3, 11, 5):
            ip = seg[8:]
            if ip and ip[0] >> 4 == 4 and len(ip) >= 20:
                ihl = (ip[0] & 0xF) * 4
                odst, op = _ipstr(ip[16:20]), ip[9]
                port = struct.unpack_from("!H", ip, ihl + 2)[0] if len(ip) >= ihl + 4 and op in (6, 17) else None
                inner = "%s%s" % (odst, ":%d/%s" % (port, "tcp" if op == 6 else "udp") if port else "")
        if proto == 1:
            if t == 3:
                key = "unreachable: " + ICMP_UNREACH.get(code, "code %d" % code)
                if code == 4 and len(seg) >= 8:
                    key += " (next-hop MTU %d)" % struct.unpack_from("!H", seg, 6)[0]
            elif t == 11:
                key = "TTL exceeded" if code == 0 else "fragment reassembly time exceeded"
            elif t == 5:
                key = "redirect"
            elif t in (0, 8):
                key = "echo " + ("reply" if t == 0 else "request")
            else:
                key = "type %d" % t
        else:
            key = {1: "unreachable", 2: "packet too big", 3: "time exceeded", 128: "echo request",
                   129: "echo reply", 133: "router solicitation", 134: "router advertisement",
                   135: "neighbor solicitation", 136: "neighbor advertisement"}.get(t, "type %d" % t)
            key = "v6 " + key
        self.icmp[key] += 1
        if len(self.icmp_ev[key]) < 8:
            self.icmp_ev[key].append("%s -> %s%s" % (src, dst, " about " + inner if inner else ""))

    # ------------------------------------------------------------- ARP
    def _arp(self, p):
        self.l3["ARP"] += 1
        if len(p) < 28:
            return
        op = struct.unpack_from("!H", p, 6)[0]
        smac, sip, tip = _mac(p[8:14]), _ipstr(p[14:18]), _ipstr(p[24:28])
        if sip != "0.0.0.0":
            self.arp_ip_macs[sip].add(smac)
        if sip == tip:
            self.garp[sip] += 1
        elif op == 1:
            self.arp_req[tip] += 1
        elif op == 2:
            self.arp_rep.add(sip)

    # ------------------------------------------------------------- results
    def result(self, name=""):
        dur = (self.t1 - self.t0) if self.t0 is not None and self.t1 is not None else 0
        problems = self._problems(dur)
        # hop distance per host from its most common TTL
        for h in self.hosts.values():
            if h["ttls"]:
                ttl = h["ttls"].most_common(1)[0][0]
                h["ttl"], h["hops"] = ttl, _initial_ttl(ttl) - ttl
        routers = {mac: ips for mac, ips in self.mac_ips.items()
                   if len(ips) >= 3 and sum(1 for i in ips if self.hosts.get(i, {}).get("hops")) >= 2}
        talkers = sorted(self.hosts.values(), key=lambda h: -(h["sent"] + h["rcvd"]))
        convs = sorted(self.convs.values(), key=lambda c: -c["bytes"])
        out_convs = []
        for c in convs[:100]:
            out_convs.append({k: c[k] for k in ("a", "b", "proto", "a_port", "b_port", "app",
                                                "packets", "bytes", "retrans", "rst", "zero_win")}
                             | {"dscp": c["dscp"].most_common(1)[0][0] if c["dscp"] else None,
                                "duration_s": round((c["last"] or 0) - (c["first"] or 0), 3)
                                if c["first"] is not None else None,
                                "mbps": round(c["bytes"] * 8 / max((c["last"] or 0) - (c["first"] or 0), 0.001) / 1e6, 3)
                                if c["first"] is not None and c["last"] != c["first"] else None})
        tl = []
        if self.timeline:
            lo, hi = min(self.timeline), max(self.timeline)
            step = max(1, (hi - lo + 1) // 300)
            for s in range(lo, hi + 1, step):
                b = sum(self.timeline.get(x, 0) for x in range(s, s + step))
                pk = sum(self.timeline_pk.get(x, 0) for x in range(s, s + step))
                tl.append({"t": s - lo, "mbps": round(b * 8 / step / 1e6, 4), "pps": round(pk / step, 1)})
        lat = sorted(self.dns["lat"])
        tcp_data = sum(f["data"] for f in self.flows.values())
        tcp_retr = sum(c["retrans"] for c in self.convs.values() if c["proto"] == "TCP")
        syn_total = len(self.syns)
        crit = len([p for p in problems if p["severity"] == "critical"])
        warn = len([p for p in problems if p["severity"] in ("serious", "warning")])
        summary = {
            "file": name, "packets": self.n, "bytes": self.bytes, "duration_s": round(dur, 3),
            "avg_mbps": round(self.bytes * 8 / dur / 1e6, 3) if dur else None,
            "hosts": len(self.hosts), "conversations": len(self.convs),
            "tcp_retrans_pct": round(100.0 * tcp_retr / tcp_data, 3) if tcp_data else None,
            "dns_fail": sum(v for k, v in self.dns["rcodes"].items() if k != "NOERROR"),
            "problems_critical": crit, "problems_warning": warn,
            "link": ", ".join(LINKTYPES.get(k, str(k)) for k in self.linktypes),
        }
        data = {
            "overview": summary | {"start": self.t0, "end": self.t1, "broadcast_pkts": self.bcast,
                                   "multicast_pkts": self.mcast, "fragments": self.frags,
                                   "truncated_pkts": self.truncated, "tcp_syns": syn_total,
                                   "flow_table_full": self.flow_overflow},
            "l3": dict(self.l3), "non_ip": dict(self.non_ip.most_common(10)),
            "apps": [{"name": k, "packets": v[0], "bytes": v[1]}
                     for k, v in sorted(self.apps.items(), key=lambda x: -x[1][1])[:25]],
            "dscp": [{"dscp": k, "packets": v, "bytes": self.dscp_bytes[k]}
                     for k, v in sorted(self.dscp.items())],
            "timeline": tl,
            "talkers": [{"ip": h["ip"], "class": _ip_class(h["ip"]), "sent": h["sent"],
                         "rcvd": h["rcvd"], "packets": h["pk_out"] + h["pk_in"],
                         "ttl": h.get("ttl"), "hops": h.get("hops"),
                         "macs": sorted(h["macs"])[:4],
                         "top_apps": [a for a, _ in h["apps"].most_common(4)],
                         "issues": sum(h["issues"].values())} for h in talkers[:40]],
            "conversations": out_convs,
            "dns": {"queries": self.dns["queries"], "responses": self.dns["responses"],
                    "rcodes": dict(self.dns["rcodes"]),
                    "unanswered": len(self.dns_q),
                    "latency_ms": {"avg": round(sum(lat) / len(lat), 2) if lat else None,
                                   "p95": round(lat[int(len(lat) * 0.95) - 1], 2) if lat else None,
                                   "max": round(lat[-1], 2) if lat else None},
                    "top_names": self.dns["names"].most_common(15)},
            "tls": {"versions": dict(self.tls), "sni": self.sni.most_common(20)},
            "http_hosts": self.http_hosts.most_common(15),
            "icmp": dict(self.icmp.most_common(20)),
            "map": self._map(talkers, convs, routers),
            "problems": problems,
        }
        status = "fail" if crit else ("warn" if warn else "pass")
        return status, summary, data

    def _problems(self, dur):
        P = []

        def add(sev, title, detail, advice, evidence=(), hosts=(), count=None):
            P.append({"severity": sev, "title": title, "detail": detail, "advice": advice,
                      "evidence": list(evidence)[:10], "hosts": sorted(set(hosts))[:20], "count": count})
            for h in hosts:
                if h in self.hosts:
                    self.hosts[h]["issues"][title] += 1

        # TCP retransmissions
        bad = [c for c in self.convs.values() if c["proto"] == "TCP" and c["packets"] >= 20
               and c["retrans"] / c["packets"] > 0.02]
        tot_r = sum(c["retrans"] for c in self.convs.values())
        tot_d = sum(f["data"] for f in self.flows.values()) or 1
        if bad or tot_r / tot_d > 0.01:
            pct = 100.0 * tot_r / tot_d
            sev = "critical" if pct > 5 else "serious" if pct > 2 else "warning"
            add(sev, "TCP retransmissions",
                "%.2f%% of TCP data segments were sent again (%d retransmissions); %d connection(s) "
                "above 2%%." % (pct, tot_r, len(bad)),
                "Look for packet loss on the path: interface errors/discards, duplex mismatch, "
                "congested or policed links, Wi-Fi quality. Run a bandwidth and QoS test across the same path.",
                ["%s:%s <-> %s:%s %s: %d of %d packets (%.1f%%)" % (
                    c["a"], c["a_port"], c["b"], c["b_port"], c["app"], c["retrans"], c["packets"],
                    100.0 * c["retrans"] / c["packets"]) for c in sorted(bad, key=lambda c: -c["retrans"])],
                [c["a"] for c in bad] + [c["b"] for c in bad], tot_r)
        # SYN outcomes
        unanswered = [(k, s) for k, s in self.syns.items() if not s["answered"] and not s["refused"]]
        refused = [(k, s) for k, s in self.syns.items() if s["refused"]]
        if unanswered:
            by = collections.Counter((k[2], k[3]) for k, _ in unanswered)
            add("serious" if len(unanswered) >= 5 else "warning", "TCP connections not answered",
                "%d connection attempt(s) got no SYN-ACK (%d retried)." % (
                    len(unanswered), sum(1 for _k, s in unanswered if s["count"] > 1)),
                "A firewall or ACL is silently dropping the traffic, the server is down, or the route "
                "back is missing. Check the policy for these destinations and ports.",
                ["%s:%d - %d attempt(s)" % (d, p, n) for (d, p), n in by.most_common(10)],
                [k[2] for k, _ in unanswered], len(unanswered))
        if refused:
            by = collections.Counter((k[2], k[3]) for k, _ in refused)
            add("warning", "TCP connections refused",
                "%d connection attempt(s) were answered with a reset." % len(refused),
                "Nothing is listening on that port, or a firewall rejects it actively. Check the "
                "service and the host firewall on the destination.",
                ["%s:%d - %d time(s)" % (d, p, n) for (d, p), n in by.most_common(10)],
                [k[2] for k, _ in refused], len(refused))
        slow = [(k, s["rtt"]) for k, s in self.syns.items() if s["rtt"] is not None and s["rtt"] > 200]
        if slow:
            add("warning", "Slow TCP handshakes",
                "%d handshake(s) took more than 200 ms (worst %.0f ms)." % (len(slow), max(r for _k, r in slow)),
                "High latency to these servers: long distance, congested WAN, overloaded server or a "
                "proxy/inspection device in the path. Compare with a traceroute.",
                ["%s -> %s:%d %.0f ms" % (k[0], k[2], k[3], r) for k, r in sorted(slow, key=lambda x: -x[1])],
                [k[2] for k, _ in slow], len(slow))
        resets = [c for c in self.convs.values() if c["rst"] and c["packets"] > 10]
        if len(resets) >= 3:
            add("warning", "Established connections reset",
                "%d busy connection(s) were torn down with a TCP reset." % len(resets),
                "Resets mid-session usually come from an idle timeout on a firewall/load balancer, "
                "an application error, or an IPS blocking the session.",
                ["%s:%d <-> %s:%d %s (%d RST)" % (c["a"], c["a_port"], c["b"], c["b_port"], c["app"], c["rst"])
                 for c in sorted(resets, key=lambda c: -c["packets"])],
                [c["b"] for c in resets], len(resets))
        zw = [c for c in self.convs.values() if c["zero_win"]]
        if zw:
            add("warning", "TCP zero window",
                "%d connection(s) advertised a zero receive window: the receiver could not keep up." % len(zw),
                "The receiving application or host is the bottleneck (CPU, disk, small buffers), not "
                "the network.",
                ["%s:%d <-> %s:%d %s: %d time(s)" % (c["a"], c["a_port"], c["b"], c["b_port"], c["app"], c["zero_win"])
                 for c in sorted(zw, key=lambda c: -c["zero_win"])],
                [c["a"] for c in zw] + [c["b"] for c in zw], sum(c["zero_win"] for c in zw))
        if self.small_mss:
            add("info", "Reduced TCP MSS",
                "%d host(s) announced an MSS below 1300 bytes." % len({h for h, _ in self.small_mss}),
                "Normal across VPNs and tunnels where MSS clamping is configured. If unexpected, run "
                "the Path MTU test.",
                ["%s MSS %d" % (h, m) for (h, m), _n in self.small_mss.most_common(10)],
                [h for h, _ in self.small_mss], len(self.small_mss))
        # DNS
        d = self.dns
        fails = sum(v for k, v in d["rcodes"].items() if k in ("SERVFAIL", "REFUSED"))
        nx = d["rcodes"].get("NXDOMAIN", 0)
        if fails:
            add("serious", "DNS server failures",
                "%d response(s) were SERVFAIL or REFUSED." % fails,
                "The resolver cannot reach upstream or authoritative servers, or refuses these clients. "
                "Check forwarders, ACLs and DNSSEC validation.",
                ["%s %s (from %s) x%d" % (n, rc, s, c) for (n, rc, s), c in d["fail_names"].most_common(10)
                 if rc != "NXDOMAIN"], [s for (_n, rc, s) in d["fail_names"] if rc != "NXDOMAIN"], fails)
        if nx >= 5:
            add("info", "DNS names that do not exist",
                "%d NXDOMAIN answer(s)." % nx,
                "Often harmless (search-suffix lookups), but repeated misses point at a stale "
                "configuration or a missing record.",
                ["%s x%d" % (n, c) for (n, rc, _s), c in d["fail_names"].most_common(10) if rc == "NXDOMAIN"], (), nx)
        unans = len(self.dns_q)
        if unans and d["queries"] and unans / d["queries"] > 0.05:
            servers = collections.Counter(k[2] for k in self.dns_q)
            add("serious", "DNS queries without an answer",
                "%d of %d queries got no response in this capture." % (unans, d["queries"]),
                "The DNS server is unreachable or overloaded, or UDP 53 is blocked. Run the DNS service test.",
                ["server %s: %d unanswered" % (s, n) for s, n in servers.most_common(5)], list(servers), unans)
        if d["slow"]:
            add("warning", "Slow DNS responses",
                "%d response(s) took more than 250 ms." % len(d["slow"]),
                "Resolver far away or slow upstream. Consider a closer/local resolver.",
                ["%.0f ms %s (server %s)" % x for x in sorted(d["slow"], reverse=True)],
                [x[2] for x in d["slow"]], len(d["slow"]))
        # ICMP
        for key, n in self.icmp.items():
            ev = self.icmp_ev[key]
            src_hosts = [e.split(" ")[0] for e in ev]
            if "fragmentation needed" in key or "packet too big" in key:
                add("warning", "Path MTU limits (ICMP fragmentation needed)", "%d message(s): %s." % (n, key),
                    "A link on the path has a smaller MTU (tunnel/VPN). This is fine as long as the "
                    "messages reach the senders; if large transfers stall, clamp TCP MSS.", ev, src_hosts, n)
            elif "prohibited" in key:
                add("warning", "Traffic blocked by ACL (ICMP prohibited)", "%d message(s): %s." % (n, key),
                    "A router or firewall rejects this traffic by policy. Review the ACL named on that device.",
                    ev, src_hosts, n)
            elif key.startswith("unreachable"):
                add("warning" if n >= 3 else "info", "ICMP %s" % key, "%d message(s)." % n,
                    "Host/port unreachable means the destination or service is not there; network "
                    "unreachable points at a missing route.", ev, src_hosts, n)
            elif key == "TTL exceeded" and n >= 20:
                add("warning", "Many TTL-exceeded messages", "%d message(s)." % n,
                    "Expected during traceroutes; otherwise a routing loop is likely. Check the routers "
                    "named in the evidence.", ev, src_hosts, n)
            elif key == "redirect":
                add("info", "ICMP redirects", "%d redirect(s)." % n,
                    "Hosts use a default gateway that is not the best next hop. Fix their gateway or "
                    "routing table.", ev, src_hosts, n)
        # ARP
        dup = {ip: macs for ip, macs in self.arp_ip_macs.items() if len(macs) > 1}
        if dup:
            add("critical", "Duplicate IP addresses (ARP)",
                "%d IP address(es) are claimed by more than one MAC address." % len(dup),
                "Two devices share an address (static IP inside the DHCP scope, cloned VM) or "
                "something is ARP-spoofing. Find the MACs on the switch (show mac address-table).",
                ["%s claimed by %s" % (ip, ", ".join(sorted(m))) for ip, m in dup.items()], list(dup), len(dup))
        noreply = [(ip, n) for ip, n in self.arp_req.items() if ip not in self.arp_rep and n >= 3]
        if noreply:
            add("warning", "ARP requests never answered",
                "%d address(es) were asked for 3+ times with no reply." % len(noreply),
                "Those hosts are down or not on this VLAN; a host or gateway configured with a wrong "
                "address will do this.",
                ["%s: %d requests" % x for x in sorted(noreply, key=lambda x: -x[1])], [ip for ip, _ in noreply],
                len(noreply))
        # broadcast / multicast
        if self.n >= 200:
            share = 100.0 * self.bcast / self.n
            if share > 15:
                add("serious" if share > 30 else "warning", "High broadcast share",
                    "%.1f%% of frames are broadcasts." % share,
                    "A busy or flat L2 domain, a broadcast storm or a loop. Check spanning tree and "
                    "consider splitting the VLAN.", [], [], self.bcast)
        if self.frags:
            add("info", "IP fragmentation", "%d fragmented packet(s)." % self.frags,
                "Fragmentation costs performance and is often dropped by firewalls. Check MTU/MSS on "
                "tunnels.", ["%s: %d fragments" % x for x in self.frag_hosts.most_common(10)],
                list(self.frag_hosts), self.frags)
        # voice QoS
        rtp = {k: v for k, v in self.rtp.items() if v["rtp"] >= 50}
        unmarked = [(k, v) for k, v in rtp.items() if v["dscp"].most_common(1)[0][0] != 46]
        if unmarked:
            add("warning", "Voice/RTP not marked EF",
                "%d probable RTP stream(s) are not carried with DSCP 46 (EF)." % len(unmarked),
                "Mark voice media EF at the phone/endpoint or the access switch and make sure the "
                "WAN trusts it, otherwise calls suffer under load. Verify with the QoS test.",
                ["%s:%d -> %s:%d DSCP %s (%d pkts)" % (k[0], k[1], k[2], k[3], v["dscp"].most_common(1)[0][0], v["pk"])
                 for k, v in unmarked], [k[0] for k, _ in unmarked], len(unmarked))
        if self.sip_dscp and self.sip_dscp.most_common(1)[0][0] not in (24, 26, 46):
            add("info", "SIP signalling not marked",
                "SIP is mostly carried with DSCP %d." % self.sip_dscp.most_common(1)[0][0],
                "Signalling is usually marked CS3 (24) or AF31 (26).", [], [], sum(self.sip_dscp.values()))
        # security
        if self.tls_old:
            add("serious", "Outdated TLS versions",
                "%d session(s) negotiated a protocol older than TLS 1.2." % sum(self.tls_old.values()),
                "Disable SSL 3.0 / TLS 1.0 / 1.1 on these servers.",
                ["%s from %s x%d" % (v, s, n) for (v, s), n in self.tls_old.most_common(10)],
                [s for (_v, s) in self.tls_old], sum(self.tls_old.values()))
        if self.cleartext:
            add("warning", "Cleartext protocols",
                "Credentials and data may cross the network unencrypted: %s." % ", ".join(
                    sorted({p for p, _ in self.cleartext})),
                "Replace Telnet/FTP/POP3/IMAP/TFTP with SSH, SFTP and TLS variants.",
                ["%s to %s (%d pkts)" % (p, s, n) for (p, s), n in self.cleartext.most_common(10)],
                [s for (_p, s) in self.cleartext], sum(self.cleartext.values()))
        if self.truncated and self.truncated / max(self.n, 1) > 0.5:
            add("info", "Capture truncated (snaplen)",
                "%d packet(s) were cut short by the capture; some checks may be incomplete." % self.truncated,
                "Capture with a full snap length (tcpdump -s 0).", [], [], self.truncated)
        if self.flow_overflow:
            add("info", "Very large capture", "More than %d flows; extra flows were not analysed." % MAX_FLOWS,
                "Filter the capture to the traffic of interest.", [], [], None)
        order = {"critical": 0, "serious": 1, "warning": 2, "info": 3}
        P.sort(key=lambda p: (order[p["severity"]], -(p["count"] or 0)))
        return P

    def _map(self, talkers, convs, routers):
        top = [h["ip"] for h in talkers if _ip_class(h["ip"]) not in ("multicast", "broadcast")][:36]
        keep = set(top)
        router_of = {}
        for mac, ips in routers.items():
            for ip in ips:
                if self.hosts.get(ip, {}).get("hops"):
                    router_of.setdefault(ip, mac)
        nodes = []
        for ip in top:
            h = self.hosts[ip]
            nodes.append({"id": ip, "type": "host", "class": _ip_class(ip), "hops": h.get("hops"),
                          "bytes": h["sent"] + h["rcvd"], "macs": sorted(h["macs"])[:3],
                          "apps": [a for a, _ in h["apps"].most_common(3)],
                          "issues": [k for k, _ in h["issues"].most_common(4)],
                          "via": router_of.get(ip)})
        used_routers = {r for ip, r in router_of.items() if ip in keep}
        for mac in used_routers:
            own = [ip for ip in routers[mac] if not self.hosts.get(ip, {}).get("hops")]
            nodes.append({"id": "router:" + mac, "type": "router", "mac": mac,
                          "ip": own[0] if own else None, "hops": 0.5,
                          "fronts": len(routers[mac]), "bytes": 0, "issues": []})
        edges = collections.defaultdict(lambda: {"bytes": 0, "packets": 0, "issues": 0, "apps": collections.Counter()})
        for c in convs:
            a, b = c["a"], c["b"]
            if a not in keep or b not in keep:
                continue
            bad = bool(c["retrans"] or c["rst"] > 1 or c["zero_win"])
            path = [a, b]
            ra, rb = router_of.get(a), router_of.get(b)
            if ra and not rb:
                path = [b, "router:" + ra, a]
            elif rb and not ra:
                path = [a, "router:" + rb, b]
            for x, y in zip(path, path[1:]):
                k = tuple(sorted((x, y)))
                e = edges[k]
                e["bytes"] += c["bytes"]
                e["packets"] += c["packets"]
                e["issues"] += bad
                e["apps"][c["app"]] += c["bytes"]
        return {"nodes": nodes,
                "edges": [{"a": k[0], "b": k[1], "bytes": v["bytes"], "packets": v["packets"],
                           "issues": v["issues"], "apps": [a for a, _ in v["apps"].most_common(3)]}
                          for k, v in sorted(edges.items(), key=lambda x: -x[1]["bytes"])[:120]]}


def analyze_file(job, path, name="", delete=True, **_):
    size = os.path.getsize(path)
    job.log("analysing %s (%.1f MB)" % (name or os.path.basename(path), size / 1e6))
    an = Analyzer()
    t0, last = time.time(), 0
    try:
        for i, (ts, lt, data, orig) in enumerate(iter_packets(path)):
            an.add(ts, lt, data, orig)
            if i - last >= 20000:
                last = i
                job.progress = {"packets": i, "pct": None}
                job.log("%d packets..." % i)
                if job.cancel.is_set():
                    raise RuntimeError("cancelled")
    except (OSError, EOFError) as e:
        if not an.n:
            raise ValueError("cannot read capture: %s" % e)
        job.log("capture ends early (%s) - analysing the %d packets read" % (e, an.n))
    finally:
        if delete:
            try:
                os.remove(path)
            except OSError:
                pass
    if not an.n:
        raise ValueError("the capture contains no packets")
    status, summary, data = an.result(name)
    job.log("%d packets, %d hosts, %d problems found in %.1f s" % (
        an.n, summary["hosts"], len(data["problems"]), time.time() - t0))
    return status, summary, data


IFACE_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,32}$")
BPF_RE = re.compile(r"^[A-Za-z0-9 .:/_()!&|<>=\[\]-]{0,300}$")


def capture(job, interface="any", seconds=30, max_packets=200000, bpf="", workdir="data", **_):
    """Capture on this probe with tcpdump, then analyse (the capture file is deleted)."""
    exe = shutil.which("tcpdump")
    if not exe:
        raise RuntimeError("tcpdump is not installed (apt install tcpdump)")
    if not IFACE_RE.match(interface or ""):
        raise ValueError("invalid interface name")
    if not BPF_RE.match(bpf or ""):
        raise ValueError("invalid characters in capture filter")
    seconds = max(1, min(int(seconds), 600))
    max_packets = max(10, min(int(max_packets), 2000000))
    os.makedirs(workdir, exist_ok=True)
    path = os.path.join(workdir, "capture-%d-%d.pcap" % (os.getpid(), int(time.time() * 1000)))
    cmd = [exe, "-i", interface, "-n", "-s", "0", "-U", "-w", path, "-c", str(max_packets)]
    if bpf.strip():
        cmd += bpf.split()
    job.log(" ".join(cmd))
    old = os.umask(0o077)
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    finally:
        os.umask(old)
    end = time.time() + seconds
    while p.poll() is None and time.time() < end and not job.cancel.is_set():
        job.progress = {"pct": min(100, 100 - (end - time.time()) / seconds * 100)}
        time.sleep(0.5)
    if p.poll() is None:
        p.send_signal(signal.SIGINT)
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
    err = (p.stderr.read() or b"").decode("utf-8", "replace").strip()
    if not os.path.exists(path) or os.path.getsize(path) <= 24:
        try:
            os.remove(path)
        except OSError:
            pass
        raise RuntimeError("capture produced no packets%s" % (": " + err.splitlines()[-1] if err else ""))
    job.log(err.splitlines()[-1] if err else "capture done")
    return analyze_file(job, path, name="live capture on %s (%ds%s)" % (
        interface, seconds, ", filter: " + bpf if bpf else ""))
