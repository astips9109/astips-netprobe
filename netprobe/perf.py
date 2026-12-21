# Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved.
# Proprietary and confidential. Unauthorized copying, distribution or use is prohibited.
"""iPerf-style throughput engine.

Native NetProbe protocol (both ends run NetProbe):

TCP  : client sends an 11-byte header  !4sBBIB  (magic, ver, mode, duration, dscp)
       mode 'U' (upload)   -> client streams, half-closes, server replies !Qd
                              (bytes received, seconds) so goodput is measured at
                              the receiver.
       mode 'D' (download) -> server streams to client for <duration> seconds.
UDP  : datagrams start with  !4sBIId  (magic, type, test_id, seq, send_ts)
       type 1 DATA, 2 FIN (seq = packets sent), 3 REPORT (JSON follows),
       4 ECHO request, 5 ECHO reply (1 byte: DSCP/TOS seen by the server).
       The server records loss, RFC 3550 jitter, reordering and the TOS byte of
       every received packet (IP_RECVTOS), which is what makes the QoS test work.

Engine 'iperf3' shells out to the iperf3 binary (-J) so the portal can also
test against any stock iperf3 server.
"""
import json
import os
import select
import shutil
import socket
import struct
import subprocess
import threading
import time

from .services import mos

MAGIC = b"NPRB"
TCP_HDR = struct.Struct("!4sBBIB")
TCP_REPLY = struct.Struct("!Qd")
UDP_HDR = struct.Struct("!4sBIId")
T_DATA, T_FIN, T_REPORT, T_ECHO, T_ECHO_REPLY = 1, 2, 3, 4, 5
IP_RECVTOS = getattr(socket, "IP_RECVTOS", 13)
IP_TOS = getattr(socket, "IP_TOS", 1)
TCP_INFO = getattr(socket, "TCP_INFO", 11)
DEFAULT_PORT = 5210
CHUNK = 128 * 1024


def dscp_to_tos(dscp):
    return (int(dscp) & 0x3F) << 2


def set_tos(sock, dscp):
    if dscp:
        sock.setsockopt(socket.IPPROTO_IP, IP_TOS, dscp_to_tos(dscp))


def tcp_info(sock):
    """Linux struct tcp_info -> rtt/retransmits/cwnd (best effort)."""
    try:
        raw = sock.getsockopt(socket.IPPROTO_TCP, TCP_INFO, 104)
        f = struct.unpack("8B24I", raw[:104])
        u = f[8:]
        return {"rtt_ms": u[15] / 1000.0, "rttvar_ms": u[16] / 1000.0, "snd_cwnd": u[18],
                "pmtu": u[13], "snd_mss": u[2], "total_retrans": u[23]}
    except (OSError, struct.error):
        return {}


def recv_tos(msg_anc):
    for level, ctype, data in msg_anc:
        if level == socket.IPPROTO_IP and ctype in (IP_TOS, IP_RECVTOS) and data:
            return data[0]
    return None


# --------------------------------------------------------------------------- server
class PerfServer:
    """TCP + UDP listener. One instance per port."""

    def __init__(self, port=DEFAULT_PORT, bind="0.0.0.0", proto="both"):
        self.port, self.bind, self.proto = int(port), bind, proto
        self.sessions = []
        self.udp_tests = {}
        self.running = False
        self.started = None
        self.lock = threading.Lock()
        self._socks = []

    def start(self):
        self.running = True
        self.started = time.time()
        if self.proto in ("tcp", "both"):
            ts = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            ts.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ts.bind((self.bind, self.port))
            ts.listen(64)
            ts.settimeout(1.0)
            self._socks.append(ts)
            threading.Thread(target=self._tcp_loop, args=(ts,), daemon=True).start()
        if self.proto in ("udp", "both"):
            us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            us.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
            us.setsockopt(socket.IPPROTO_IP, IP_RECVTOS, 1)
            try:
                us.bind((self.bind, self.port))
            except OSError:
                self.stop()
                raise
            us.settimeout(1.0)
            self._socks.append(us)
            threading.Thread(target=self._udp_loop, args=(us,), daemon=True).start()
        return self

    def stop(self):
        self.running = False
        for s in self._socks:
            try:
                s.close()
            except OSError:
                pass
        self._socks = []

    def _add_session(self, s):
        with self.lock:
            self.sessions.insert(0, s)
            del self.sessions[200:]

    def status(self):
        return {"port": self.port, "bind": self.bind, "proto": self.proto,
                "running": self.running, "started": self.started,
                "sessions": self.sessions[:50]}

    # -- TCP
    def _tcp_loop(self, ls):
        while self.running:
            try:
                conn, peer = ls.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._tcp_conn, args=(conn, peer), daemon=True).start()

    def _tcp_conn(self, conn, peer):
        sess = {"proto": "tcp", "peer": "%s:%d" % peer, "start": time.time(), "state": "active"}
        try:
            conn.settimeout(10)
            hdr = b""
            while len(hdr) < TCP_HDR.size:
                d = conn.recv(TCP_HDR.size - len(hdr))
                if not d:
                    return
                hdr += d
            magic, _ver, mode, duration, dscp = TCP_HDR.unpack(hdr)
            if magic != MAGIC:
                sess["state"] = "rejected (not a NetProbe client)"
                self._add_session(sess)
                return
            mode = chr(mode)
            sess.update(mode="upload" if mode == "U" else "download", dscp=dscp)
            self._add_session(sess)
            t0 = time.time()
            total = 0
            if mode == "U":
                conn.settimeout(duration + 15)
                while True:
                    d = conn.recv(CHUNK)
                    if not d:
                        break
                    total += len(d)
                    sess["bytes"] = total
                el = time.time() - t0
                conn.sendall(TCP_REPLY.pack(total, el))
            else:
                set_tos(conn, dscp)
                buf = os.urandom(CHUNK)
                end = t0 + duration
                while time.time() < end and self.running:
                    total += conn.send(buf)
                    sess["bytes"] = total
                el = time.time() - t0
                conn.shutdown(socket.SHUT_WR)
            sess.update(bytes=total, seconds=round(el, 3),
                        mbps=round(total * 8 / el / 1e6, 2) if el else 0,
                        state="complete", tcp=tcp_info(conn))
        except (OSError, struct.error) as e:
            sess["state"] = "error: %s" % e
        finally:
            conn.close()

    # -- UDP
    def _udp_loop(self, us):
        while self.running:
            try:
                data, anc, _flags, peer = us.recvmsg(65535, socket.CMSG_SPACE(4))
            except socket.timeout:
                self._expire()
                continue
            except OSError:
                break
            now = time.time()
            if len(data) < UDP_HDR.size:
                continue
            magic, typ, tid, seq, ts = UDP_HDR.unpack_from(data)
            if magic != MAGIC:
                continue
            tos = recv_tos(anc)
            if typ == T_ECHO:
                # echo back, re-marked with the TOS we received (shows return path remarking)
                try:
                    us.setsockopt(socket.IPPROTO_IP, IP_TOS, tos or 0)
                    us.sendto(UDP_HDR.pack(MAGIC, T_ECHO_REPLY, tid, seq, ts) + bytes([tos or 0]), peer)
                    us.setsockopt(socket.IPPROTO_IP, IP_TOS, 0)
                except OSError:
                    pass
                self._udp_track(tid, peer, seq, ts, now, len(data), tos, echo=True)
                continue
            if typ == T_DATA:
                self._udp_track(tid, peer, seq, ts, now, len(data), tos)
            elif typ == T_FIN:
                st = self.udp_tests.get(tid)
                rep = self._udp_report(st, seq) if st else {"received": 0, "sent": seq}
                payload = UDP_HDR.pack(MAGIC, T_REPORT, tid, seq, now) + json.dumps(rep).encode()
                try:
                    us.sendto(payload, peer)
                except OSError:
                    pass

    def _udp_track(self, tid, peer, seq, ts, now, size, tos, echo=False):
        st = self.udp_tests.get(tid)
        if st is None:
            st = {"first": now, "last": now, "received": 0, "bytes": 0, "max_seq": -1,
                  "ooo": 0, "jitter": 0.0, "prev_transit": None, "tos": {}, "peer": peer,
                  "echo": echo}
            self.udp_tests[tid] = st
            sess = {"proto": "udp", "peer": "%s:%d" % peer, "start": now, "state": "active",
                    "mode": "qos-echo" if echo else "upload", "test_id": tid, "_st": st}
            self._add_session(sess)
        st["last"] = now
        st["received"] += 1
        st["bytes"] += size
        if seq < st["max_seq"]:
            st["ooo"] += 1
        else:
            st["max_seq"] = seq
        transit = now - ts
        if st["prev_transit"] is not None:
            d = abs(transit - st["prev_transit"])
            st["jitter"] += (d - st["jitter"]) / 16.0
        st["prev_transit"] = transit
        k = str(tos >> 2 if tos is not None else "n/a")
        st["tos"][k] = st["tos"].get(k, 0) + 1

    def _udp_report(self, st, sent):
        el = max(st["last"] - st["first"], 1e-6)
        lost = max(sent - st["received"], 0)
        rep = {"sent": sent, "received": st["received"], "lost": lost,
               "loss_pct": round(100.0 * lost / sent, 3) if sent else 0,
               "jitter_ms": round(st["jitter"] * 1000, 3), "out_of_order": st["ooo"],
               "bytes": st["bytes"], "seconds": round(el, 3),
               "mbps": round(st["bytes"] * 8 / el / 1e6, 3), "dscp_seen": st["tos"]}
        for s in self.sessions:
            if s.get("_st") is st:
                s.update({k: v for k, v in rep.items() if k != "dscp_seen"}, state="complete",
                         dscp_seen=st["tos"])
        return rep

    def _expire(self):
        now = time.time()
        for tid in [t for t, s in self.udp_tests.items() if now - s["last"] > 120]:
            del self.udp_tests[tid]
        for s in self.sessions:
            st = s.get("_st")
            if st is not None and s["state"] == "active" and now - st["last"] > 5:
                s.update(state="complete", received=st["received"], bytes=st["bytes"],
                         jitter_ms=round(st["jitter"] * 1000, 3), dscp_seen=st["tos"])


# --------------------------------------------------------------------------- client
def _tcp_stream(host, port, mode, duration, dscp, counter, idx, results, stop, window):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        set_tos(s, dscp)
        if window:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF if mode == "U" else socket.SO_RCVBUF,
                         int(window))
        s.settimeout(5)
        t_c = time.time()
        s.connect((host, port))
        connect_ms = (time.time() - t_c) * 1000
        s.sendall(TCP_HDR.pack(MAGIC, 1, ord(mode), int(duration), int(dscp)))
        s.settimeout(duration + 15)
        t0 = time.time()
        if mode == "U":
            buf = os.urandom(CHUNK)
            end = t0 + duration
            while time.time() < end and not stop.is_set():
                counter[idx] += s.send(buf)
            info = tcp_info(s)
            s.shutdown(socket.SHUT_WR)
            rep = b""
            while len(rep) < TCP_REPLY.size:
                d = s.recv(TCP_REPLY.size - len(rep))
                if not d:
                    break
                rep += d
            rx_bytes, rx_sec = TCP_REPLY.unpack(rep) if len(rep) == TCP_REPLY.size else (0, 0)
        else:
            while not stop.is_set():
                d = s.recv(CHUNK)
                if not d:
                    break
                counter[idx] += len(d)
            info = tcp_info(s)
            rx_bytes, rx_sec = counter[idx], time.time() - t0
        results[idx] = {"stream": idx + 1, "sent": counter[idx], "received": rx_bytes,
                        "seconds": round(rx_sec, 3), "connect_ms": round(connect_ms, 2),
                        "mbps": round(rx_bytes * 8 / rx_sec / 1e6, 2) if rx_sec else 0, **info}
    except OSError as e:
        results[idx] = {"stream": idx + 1, "error": str(e)}
    finally:
        s.close()


MAX_DURATION = 3600
MAX_STREAMS = 128
MAX_PORTS = 64


def port_list(ports, port=DEFAULT_PORT):
    """'5210' / '5210-5217' / '5210,5212' -> [ports] (one stream per port, round-robin)."""
    from .services import parse_ports
    out = parse_ports(ports) if str(ports or "").strip() else []
    return out[:MAX_PORTS] or [int(port)]


def run_tcp_client(job, host, port=DEFAULT_PORT, duration=10, streams=1, direction="upload",
                   dscp=0, window=0, ports="", **_):
    host = socket.gethostbyname(host)
    plist = port_list(ports, port)
    duration = max(1, min(int(duration), MAX_DURATION))
    streams = max(1, min(int(streams), MAX_STREAMS))
    if direction == "bidir":
        streams = max(2, streams + streams % 2)
    modes = ["U" if (direction == "upload" or (direction == "bidir" and i % 2 == 0)) else "D"
             for i in range(streams)]
    counter, results = [0] * streams, [None] * streams
    stop = job.cancel
    job.log("TCP %s to %s port(s) %s  %ds  %d stream(s)  DSCP %s" % (
        direction, host, _plist_txt(plist), duration, streams, dscp))
    threads = [threading.Thread(target=_tcp_stream, daemon=True,
                                args=(host, plist[i % len(plist)], modes[i], duration, int(dscp),
                                      counter, i, results, stop, window)) for i in range(streams)]
    for t in threads:
        t.start()
    intervals, t0, last = [], time.time(), time.time()
    prev = {"U": 0, "D": 0}
    while any(t.is_alive() for t in threads):
        time.sleep(0.25)
        now = time.time()
        if now - last >= 1.0 or not any(t.is_alive() for t in threads):
            tot = {m: sum(c for c, mm in zip(counter, modes) if mm == m) for m in "UD"}
            rate = {m: (tot[m] - prev[m]) * 8 / max(now - last, 1e-6) / 1e6 for m in "UD"}
            iv = {"t": round(now - t0, 2), "mbps": round(rate["U"] + rate["D"], 2)}
            if direction == "bidir":
                iv.update(up=round(rate["U"], 2), down=round(rate["D"], 2))
            intervals.append(iv)
            job.progress = {"intervals": intervals, "pct": min(100, (now - t0) / duration * 100)}
            prev, last = tot, now
    for i, r in enumerate(results):
        if r:
            r.update(port=plist[i % len(plist)], dir="upload" if modes[i] == "U" else "download")
    errs = [r for r in results if r and "error" in r]
    ok = [r for r in results if r and "error" not in r]
    if not ok:
        raise RuntimeError("all streams failed: %s" % (errs[0]["error"] if errs else "unknown"))

    def goodput(rs):
        rs = [r for r in rs if r]
        secs = max([r["seconds"] for r in rs] or [0]) or duration
        return round(sum(r["received"] for r in rs) * 8 / secs / 1e6, 2) if rs else None
    vals = [i["mbps"] for i in intervals if i["mbps"] > 0] or [0]
    summary = {"protocol": "TCP", "direction": direction, "mbps": goodput(ok),
               "bytes": sum(r["received"] for r in ok), "seconds": max(r["seconds"] for r in ok),
               "streams": streams, "ports": _plist_txt(plist), "dscp": int(dscp),
               "min_mbps": min(vals), "max_mbps": max(vals),
               "retransmits": sum(r.get("total_retrans", 0) for r in ok),
               "rtt_ms": round(sum(r.get("rtt_ms", 0) for r in ok) / len(ok), 2),
               "connect_ms": round(sum(r["connect_ms"] for r in ok) / len(ok), 2),
               "failed_streams": len(errs)}
    if direction == "bidir":
        summary["upload_mbps"] = goodput([r for r in ok if r["dir"] == "upload"])
        summary["download_mbps"] = goodput([r for r in ok if r["dir"] == "download"])
    job.log("Result %.2f Mbit/s, %d retransmits%s" % (
        summary["mbps"], summary["retransmits"],
        "  (up %s / down %s)" % (summary["upload_mbps"], summary["download_mbps"])
        if direction == "bidir" else ""))
    for e in errs:
        job.log("stream %d (port %s) failed: %s" % (e["stream"], e.get("port"), e["error"]))
    return ("warn" if errs else "pass"), summary, {"intervals": intervals, "streams": results}


def _plist_txt(plist):
    if len(plist) > 2 and plist == list(range(plist[0], plist[-1] + 1)):
        return "%d-%d" % (plist[0], plist[-1])
    return ",".join(map(str, plist))


def udp_handshake(host, port, tries=3, timeout=1.0):
    """Confirm a NetProbe listener answers on host:port/udp before sending any load."""
    tid = int.from_bytes(os.urandom(4), "big")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        for i in range(tries):
            s.sendto(UDP_HDR.pack(MAGIC, T_ECHO, tid, i, time.time()), (host, port))
            try:
                while True:
                    data, _ = s.recvfrom(2048)
                    if len(data) >= UDP_HDR.size:
                        m, typ, rtid, _q, _t = UDP_HDR.unpack_from(data)
                        if m == MAGIC and typ == T_ECHO_REPLY and rtid == tid:
                            return True
            except socket.timeout:
                continue
            except OSError:
                return False
    return False


def _udp_stream(host, port, duration, bps, length, dscp, counter, idx, results, stop):
    """One UDP sender. bps == 0 -> unpaced: as fast as the host and NIC allow (flood)."""
    tid = int.from_bytes(os.urandom(4), "big")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        set_tos(s, dscp)
        pad = os.urandom(length - UDP_HDR.size)
        dst = (host, port)
        seq, t0 = 0, time.time()
        end = t0 + duration
        pack = UDP_HDR.pack
        if bps <= 0:
            while not stop.is_set():
                if time.time() >= end:
                    break
                for _ in range(64):
                    try:
                        s.sendto(pack(MAGIC, T_DATA, tid, seq, time.time()) + pad, dst)
                        seq += 1
                    except OSError:  # ENOBUFS: the NIC queue is full - that is the line rate
                        time.sleep(0.0002)
                        break
                counter[idx] = seq * length
        else:
            gap = length * 8 / bps
            owed, tick = 0.0, t0
            while not stop.is_set():
                now = time.time()
                if now >= end:
                    break
                owed = min(owed + (now - tick) / gap, max(64.0, 0.02 / gap))  # cap catch-up ~20ms
                tick = now
                while owed >= 1:
                    try:
                        s.sendto(pack(MAGIC, T_DATA, tid, seq, time.time()) + pad, dst)
                        seq += 1
                    except OSError:
                        break
                    owed -= 1
                counter[idx] = seq * length
                time.sleep(min(gap, 0.001))
        sent_secs = max(time.time() - t0, 1e-6)
        time.sleep(0.2)  # let the last datagrams land before asking for the report
        s.settimeout(0.5)
        report = None
        for _ in range(12):
            s.sendto(pack(MAGIC, T_FIN, tid, seq, time.time()), dst)
            try:
                data, _ = s.recvfrom(65535)
                m, typ, rtid, _s, _t = UDP_HDR.unpack_from(data)
                if m == MAGIC and typ == T_REPORT and rtid == tid:
                    report = json.loads(data[UDP_HDR.size:])
                    break
            except (socket.timeout, ValueError, struct.error):
                continue
        results[idx] = {"stream": idx + 1, "port": port, "sent_packets": seq,
                        "sent_mbps": round(seq * length * 8 / sent_secs / 1e6, 2),
                        "report": report}
        if not report:
            results[idx]["error"] = "no report from the server"
    except OSError as e:
        results[idx] = {"stream": idx + 1, "port": port, "error": str(e)}
    finally:
        s.close()


def run_udp_client(job, host, port=DEFAULT_PORT, duration=10, bandwidth_mbps=10, length=1400,
                   dscp=0, streams=1, ports="", rate_mode="target", **_):
    host = socket.gethostbyname(host)
    plist = port_list(ports, port)
    duration = max(1, min(int(duration), MAX_DURATION))
    streams = max(1, min(int(streams), MAX_STREAMS))
    length = max(UDP_HDR.size, min(int(length), 65000))
    flood = rate_mode == "flood" or float(bandwidth_mbps or 0) <= 0
    total_bps = 0 if flood else float(bandwidth_mbps) * 1e6
    for p in plist:  # safety + clear error: only ever load a cooperating NetProbe listener
        if not udp_handshake(host, p):
            raise RuntimeError("no NetProbe listener answered on %s:%d/udp - start the server role "
                               "(or 'netprobe --server-only --listen %d') on the far end and allow "
                               "UDP %d through firewalls" % (host, p, p, p))
    job.log("UDP to %s port(s) %s  %ds  %s  %d stream(s)  %dB datagrams  DSCP %s" % (
        host, _plist_txt(plist), duration,
        "FLOOD (max rate)" if flood else "target %.1f Mbit/s" % (total_bps / 1e6),
        streams, length, dscp))
    counter, results = [0] * streams, [None] * streams
    threads = [threading.Thread(target=_udp_stream, daemon=True,
                                args=(host, plist[i % len(plist)], duration, total_bps / streams,
                                      length, int(dscp), counter, i, results, job.cancel))
               for i in range(streams)]
    for t in threads:
        t.start()
    intervals, t0, last, prev = [], time.time(), time.time(), 0
    while any(t.is_alive() for t in threads):
        time.sleep(0.25)
        now = time.time()
        if now - last >= 1.0 and now - t0 <= duration + 0.5:
            tot = sum(counter)
            intervals.append({"t": round(now - t0, 2),
                              "mbps": round((tot - prev) * 8 / (now - last) / 1e6, 2)})
            job.progress = {"intervals": intervals, "pct": min(100, (now - t0) / duration * 100)}
            prev, last = tot, now
    reps = [r["report"] for r in results if r and r.get("report")]
    sent = sum(r.get("sent_packets", 0) for r in results if r)
    summary = {"protocol": "UDP", "direction": "upload", "dscp": int(dscp), "length": length,
               "rate_mode": "flood" if flood else "target",
               "target_mbps": None if flood else round(total_bps / 1e6, 3),
               "streams": streams, "ports": _plist_txt(plist), "sent_packets": sent,
               "sent_mbps": round(sum(r.get("sent_mbps", 0) for r in results if r), 2)}
    vals = [i["mbps"] for i in intervals if i["mbps"] > 0] or [0]
    summary.update(min_mbps=min(vals), max_mbps=max(vals))
    if not reps:
        summary.update(mbps=0, loss_pct=100.0, error="no report from the server (is NetProbe "
                       "listening on %s, and is UDP allowed?)" % _plist_txt(plist))
        job.log(summary["error"])
        return "fail", summary, {"intervals": intervals, "streams": results}
    rx = sum(r["received"] for r in reps)
    lost = sum(r["lost"] for r in reps)
    seen = {}
    for r in reps:
        for k, v in (r.get("dscp_seen") or {}).items():
            seen[k] = seen.get(k, 0) + v
    summary.update(mbps=round(sum(r["mbps"] for r in reps), 2), received=rx, lost=lost,
                   loss_pct=round(100.0 * lost / max(sent, 1), 3),
                   jitter_ms=max(r["jitter_ms"] for r in reps),
                   out_of_order=sum(r["out_of_order"] for r in reps), dscp_seen=seen,
                   failed_streams=len([r for r in results if not r or "error" in r]))
    job.log("Receiver %.2f Mbit/s  loss %.2f%%  jitter %.3f ms  (sent %.2f Mbit/s)" % (
        summary["mbps"], summary["loss_pct"], summary["jitter_ms"], summary["sent_mbps"]))
    if flood:
        # Loss is the point of a flood: the receive rate is the bandwidth the path can carry.
        summary["note"] = ("Flood mode: the receive rate (%.2f Mbit/s) is the capacity the path "
                           "delivered; loss is expected once the link is saturated." % summary["mbps"])
        status = "warn" if summary["failed_streams"] else "pass"
    else:
        status = "pass" if summary["loss_pct"] < 1 else ("warn" if summary["loss_pct"] < 5 else "fail")
    return status, summary, {"intervals": intervals, "streams": results}


def run_iperf3_client(job, host, port=5201, duration=10, streams=1, direction="upload",
                      protocol="tcp", bandwidth_mbps=10, length=0, dscp=0, rate_mode="target", **_):
    exe = shutil.which("iperf3")
    if not exe:
        raise RuntimeError("iperf3 binary not installed (apt install iperf3)")
    cmd = [exe, "-c", str(host), "-p", str(int(port)), "-t", str(max(1, min(int(duration), MAX_DURATION))),
           "-P", str(max(1, min(int(streams), MAX_STREAMS))), "-J"]
    if protocol == "udp":
        flood = rate_mode == "flood" or float(bandwidth_mbps or 0) <= 0
        cmd += ["-u", "-b", "0" if flood else "%sM" % float(bandwidth_mbps)]
    if int(length or 0):
        cmd += ["-l", str(int(length))]
    if direction == "download":
        cmd.append("-R")
    elif direction == "bidir":
        cmd.append("--bidir")
    if int(dscp):
        cmd += ["-S", str(dscp_to_tos(dscp))]
    job.log(" ".join(cmd))
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=int(duration) + 30)
    try:
        j = json.loads(p.stdout)
    except ValueError:
        raise RuntimeError(p.stderr.strip() or p.stdout.strip() or "iperf3 failed")
    if j.get("error"):
        raise RuntimeError("iperf3: " + j["error"])
    intervals = [{"t": round(i["sum"]["end"], 2), "mbps": round(i["sum"]["bits_per_second"] / 1e6, 2)}
                 for i in j.get("intervals", [])]
    end = j.get("end", {})
    summary = {"protocol": protocol.upper(), "direction": direction, "engine": "iperf3",
               "streams": int(streams), "dscp": int(dscp)}
    if protocol == "udp":
        s = end.get("sum", {})
        summary.update(mbps=round(s.get("bits_per_second", 0) / 1e6, 2),
                       jitter_ms=round(s.get("jitter_ms", 0), 3),
                       loss_pct=round(s.get("lost_percent", 0), 3), lost=s.get("lost_packets"))
        status = "pass" if summary["loss_pct"] < 1 else "warn" if summary["loss_pct"] < 5 else "fail"
    else:
        r, sn = end.get("sum_received", {}), end.get("sum_sent", {})
        summary.update(mbps=round(r.get("bits_per_second", 0) / 1e6, 2),
                       retransmits=sn.get("retransmits", 0), bytes=r.get("bytes"))
        status = "pass"
    vals = [i["mbps"] for i in intervals] or [0]
    summary.update(min_mbps=min(vals), max_mbps=max(vals))
    return status, summary, {"intervals": intervals, "iperf3": end}


def run_perf(job, engine="native", protocol="tcp", **kw):
    if engine == "iperf3":
        return run_iperf3_client(job, protocol=protocol, **kw)
    if protocol == "udp":
        return run_udp_client(job, **kw)
    return run_tcp_client(job, **kw)


# --------------------------------------------------------------------------- QoS
DSCP_CLASSES = {
    "CS0 / BE": 0, "CS1 (scavenger)": 8, "AF11": 10, "AF21": 18, "AF31": 26, "CS3 (signaling)": 24,
    "AF41 (video)": 34, "CS4": 32, "CS5": 40, "EF (voice)": 46, "CS6 (net control)": 48,
    "CS7": 56,
}


def run_qos(job, host, port=DEFAULT_PORT, classes=None, count=50, interval_ms=20, **_):
    """For each DSCP value send echo probes to a NetProbe server. The server reports
    the DSCP it actually received (forward path) and re-marks the reply with it, so
    we also see what the return path does. Per class: loss, RTT, jitter, remarking."""
    host = socket.gethostbyname(host)
    port, count = int(port), max(5, min(int(count), 1000))
    classes = classes or [0, 10, 18, 26, 34, 46, 48]
    names = {v: k for k, v in DSCP_CLASSES.items()}
    rows = []
    for ci, dscp in enumerate(classes):
        dscp = int(dscp)
        if job.cancel.is_set():
            break
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.IPPROTO_IP, IP_RECVTOS, 1)
        set_tos(s, dscp)
        s.setblocking(False)
        tid = int.from_bytes(os.urandom(4), "big")
        rtts, fwd, ret, got = [], {}, {}, set()

        def drain(wait):
            deadline = time.time() + wait
            while True:
                r, _, _ = select.select([s], [], [], max(0, deadline - time.time()))
                if not r:
                    return
                try:
                    data, anc, _f, _p = s.recvmsg(2048, socket.CMSG_SPACE(4))
                except BlockingIOError:
                    continue
                now = time.time()
                if len(data) < UDP_HDR.size + 1:
                    continue
                m, typ, rtid, seq, ts = UDP_HDR.unpack_from(data)
                if m != MAGIC or typ != T_ECHO_REPLY or rtid != tid or seq in got:
                    continue
                got.add(seq)
                rtts.append((now - ts) * 1000)
                f = data[UDP_HDR.size] >> 2
                fwd[f] = fwd.get(f, 0) + 1
                rt = recv_tos(anc)
                rk = rt >> 2 if rt is not None else -1
                ret[rk] = ret.get(rk, 0) + 1

        for seq in range(count):
            try:
                s.sendto(UDP_HDR.pack(MAGIC, T_ECHO, tid, seq, time.time()) + b"\0" * 100,
                         (host, port))
            except OSError:
                pass
            drain(int(interval_ms) / 1000.0)
        drain(1.0)
        s.close()
        recv = len(rtts)
        jit = (sum(abs(rtts[i] - rtts[i - 1]) for i in range(1, recv)) / (recv - 1)) if recv > 1 else 0
        fwd_dscp = max(fwd, key=fwd.get) if fwd else None
        ret_dscp = max(ret, key=ret.get) if ret else None
        preserved = fwd_dscp == dscp
        row = {"class": names.get(dscp, "DSCP %d" % dscp), "dscp": dscp, "sent": count,
               "received": recv, "loss_pct": round(100.0 * (count - recv) / count, 2),
               "rtt_avg": round(sum(rtts) / recv, 3) if recv else None,
               "rtt_min": round(min(rtts), 3) if recv else None,
               "rtt_max": round(max(rtts), 3) if recv else None,
               "jitter_ms": round(jit, 3), "fwd_dscp_seen": fwd_dscp,
               "fwd_dscp_hist": fwd, "ret_dscp_seen": ret_dscp if ret_dscp != -1 else None,
               "preserved": preserved if recv else None,
               "mos": mos(sum(rtts) / recv / 2, jit, 100.0 * (count - recv) / count) if recv else None,
               # the far end re-marks its reply with the DSCP it received, so the return
               # path is judged against that value
               "return_preserved": (ret_dscp == fwd_dscp) if recv and ret_dscp != -1 else None}
        rows.append(row)
        job.log("%-18s sent %d recv %d  fwd DSCP seen %s  ret %s  rtt %s ms" % (
            row["class"], count, recv, fwd_dscp, row["ret_dscp_seen"], row["rtt_avg"]))
        job.progress = {"rows": rows, "pct": (ci + 1) / len(classes) * 100}
    if not any(r["received"] for r in rows):
        summary = {"classes": len(rows), "error": "no echo replies - is the NetProbe server "
                   "running on %s:%d/udp?" % (host, port)}
        return "fail", summary, {"rows": rows}
    remarked = [r for r in rows if r["received"] and not r["preserved"]]
    summary = {"classes": len(rows), "preserved": len(rows) - len(remarked),
               "remarked": len(remarked),
               "remarked_classes": ["%s->%s" % (r["dscp"], r["fwd_dscp_seen"]) for r in remarked],
               "worst_loss_pct": max(r["loss_pct"] for r in rows),
               "min_mos": min([r["mos"] for r in rows if r["mos"] is not None], default=None)}
    status = "pass" if not remarked and summary["worst_loss_pct"] < 1 else "warn"
    return status, summary, {"rows": rows}
