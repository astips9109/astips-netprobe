# NetProbe

A web portal for network administrators, built for Kali Linux. It works like iPerf, but adds:

- **Throughput testing.** Choose client or server role in the browser. TCP or UDP, upload or download, parallel streams, UDP target bandwidth, datagram size, socket buffers, custom ports.
- **DSCP / QoS tagging.** Mark any test's traffic with a DSCP value. A dedicated QoS test reports, for each class, whether the network **preserved, re-marked or bleached** your markings in each direction, plus per-class loss, RTT and jitter.
- **Service tests:**
  - **DNS:** any record type, UDP or TCP, latency over repeated queries.
  - **NTP:** stratum, offset, delay, ref-id, leap status.
  - **ICMP:** native ping with DSCP, loss, jitter and an RTT chart.
  - **RADIUS / Cisco ISE:** PAP Access-Request, MAB (Call-Check) or Status-Server. Sends Message-Authenticator, verifies the shared secret from the response authenticator, and decodes reply attributes (VLAN, Filter-Id, Class, cisco-av-pair…).
  - **Printing:** JetDirect/PJL status, IPP Get-Printer-Attributes (model and state), LPD queue state.
  - **Active Directory / domain controllers:** SRV discovery, DC port matrix (DNS, Kerberos, RPC, LDAP, SMB, kpasswd, LDAPS, GC, ADWS, WinRM), LDAP rootDSE (naming context and functional levels), CLDAP over UDP 389, LDAPS/GC TLS handshake, DC NTP, and **clock skew** (Kerberos fails above 5 minutes).
  - **TCP port checks:** lists and ranges.
- **Traceroute.** MTR-style multi-round tracing with ICMP, UDP or TCP SYN probes. Per-hop loss, best/avg/worst/stdev, reverse DNS, address classification and ECMP detection. Includes a **visual hop map**.
- **Network map.** Merges every stored trace into one topology, so you can see shared routers and where paths diverge.
- **Reports.** Pass/warn/fail statistics, throughput and latency trends, per-server averages and a drill-down into every stored result. Export as CSV, JSON, a static HTML report, or print to PDF.

It needs only Python 3 and Flask; every protocol is implemented with the standard library. The UI loads nothing from the internet, so it works on isolated networks.

## Install (Kali)

```bash
sudo ./install.sh              # installs deps, /opt/netprobe and the `netprobe` command
sudo ./install.sh --service    # ...and runs it as a systemd service (config: /etc/default/netprobe)
```

Or run it from the source folder:

```bash
sudo apt install python3-flask iperf3 traceroute
sudo python3 app.py --listen 5210
```

Then browse to `http://<kali-ip>:8080`.

### Options

| Flag | Meaning |
|---|---|
| `--port 8080` / `--host 0.0.0.0` | Portal address |
| `--listen 5210` | Start the TCP+UDP test listener (server role) at startup |
| `--server-only --listen 5210` | Headless far-end endpoint: no portal, like `iperf3 -s` |
| `--auth user:pass` | HTTP basic auth on the portal (or set `NETPROBE_AUTH`) |
| `--cert cert.pem --key key.pem` | Serve the portal over HTTPS |
| `--db path` | SQLite results database (default `data/netprobe.db`) |

Run as root (or with `CAP_NET_RAW`) for native ICMP and parallel traceroute. Without root, ICMP and traceroute fall back to the system `ping` / `traceroute`.

## Typical setup

```
 [Kali A: portal, client] ---- network under test ---- [Kali B: netprobe --server-only --listen 5210]
```

1. On the far end, run `sudo netprobe --server-only --listen 5210`. Alternatively, open its portal and go to **Throughput → Server → Start listener**.
2. On the near end, go to **Throughput → Client**, enter the far end's IP, choose TCP/UDP and a DSCP value, and run.
3. **QoS / DSCP** uses the same listener. Open TCP and UDP on the port in any firewall along the path.
4. To test against an existing iperf3 server, choose the **iperf3** engine (default port 5201).

## Reading results

- **QoS:** "re-marked 46 → 0" means EF was bleached somewhere on the forward path. The far end replies with the DSCP it *received*, so the return path column shows whether the return direction keeps that value.
- **Traceroute:** loss that appears at one hop but not at later hops is usually the router rate-limiting its own ICMP replies. It is shown as *(rate-limited)*, and hop colours use the loss that persists towards the destination.
- **RADIUS:**
  - *Timeout*: ISE doesn't know this probe as a network device, or UDP 1812 is blocked.
  - *Shared secret mismatch*: the response authenticator failed to verify.
  - *Access-Reject*: the server and secret are fine, so look at the policy set or identity store.

## Native protocol

TCP and UDP tests use a small header (`NPRB` magic). UDP probes carry a sequence number and a send timestamp, from which the receiver computes RFC 3550 jitter, loss and reordering. It also reads the received TOS byte of every packet (`IP_RECVTOS`), which is how DSCP preservation is measured. See `netprobe/perf.py`.

## Security notes

- Only use the tool on networks you are authorised to test.
- Use `--auth` and `--cert/--key` when the portal is reachable by others.
- RADIUS secrets and passwords are never stored: they are redacted from saved results.
