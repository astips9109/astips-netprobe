<p align="center"><img src="static/logo.png" alt="AST-IP Solutions" width="320"></p>

# AST-IP NetProbe

> **Proprietary software. © 2026 AST-IP Solutions Inc. All rights reserved.**
> AST-IP NetProbe is the exclusive property of AST-IP Solutions Inc. It may only be used by authorized personnel, on networks they have explicit permission to test. See [LICENSE](LICENSE) and the **About & legal** page in the portal.

A web portal for network administrators, built for Kali Linux. It works like iPerf, but adds continuous monitoring, alerting and distributed test agents in the spirit of synthetic-monitoring platforms:

### Continuous monitoring
- **Monitors.** Any test can be saved as a monitor ("⏱ Schedule as monitor" on every test page) and runs every 1 min to 24 h. A health grid on the dashboard shows each monitor's latest status and a status strip of recent runs.
- **Monitor detail.** Status timeline, a trend chart per key metric (latency, loss, jitter, MOS, throughput, HTTP time, path MTU…), the **path history** of traceroute monitors with changed hops highlighted, the latest hop map, and the monitor's alerts and runs.
- **Alerts.** Rules for *test failed*, *status not pass*, *metric above/below threshold* and *route changed*. Six sensible rules are pre-loaded. Alerts are de-duplicated, counted, and clear by themselves when the condition goes away. Notifications go to a **webhook** (JSON with a `text` field, so Slack/Teams incoming webhooks work) and/or **syslog** (UDP, local0).
- **Distributed agents.** Install NetProbe at branch sites and start it with `--agent-token`. The central portal can then run any test *from* that agent ("Run from" on every test page), and monitors can run from agents too: one pane of glass for many vantage points.
- **Retention.** Results older than N days (default 90) are purged automatically.

### Tests
- **Throughput testing.** Choose client or server role in the browser. TCP or UDP, upload or download, parallel streams, UDP target bandwidth, datagram size, socket buffers, custom ports.
- **DSCP / QoS tagging.** Mark any test's traffic with a DSCP value. A dedicated QoS test reports, for each class, whether the network **preserved, re-marked or bleached** your markings in each direction, plus per-class loss, RTT, jitter and a **voice MOS score**.
- **Service tests:**
  - **HTTP / HTTPS:** timing waterfall (DNS, connect, TLS, server wait, download), status code, content match, and **certificate expiry** (also for self-signed or internal-CA certificates).
  - **Path MTU:** finds the largest packet that passes unfragmented, names the hop reporting a smaller MTU, and detects **PMTUD black holes** (tunnels, VPNs, SD-WAN overlays).
  - **DNS:** any record type, UDP or TCP, latency over repeated queries.
  - **NTP:** stratum, offset, delay, ref-id, leap status.
  - **ICMP:** native ping with DSCP, loss, jitter, MOS and an RTT chart.
  - **RADIUS / Cisco ISE:** PAP Access-Request, MAB (Call-Check) or Status-Server. Sends Message-Authenticator, verifies the shared secret from the response authenticator, and decodes reply attributes (VLAN, Filter-Id, Class, cisco-av-pair…).
  - **Printing:** JetDirect/PJL status, IPP Get-Printer-Attributes (model and state), LPD queue state.
  - **Active Directory / domain controllers:** SRV discovery, DC port matrix (DNS, Kerberos, RPC, LDAP, SMB, kpasswd, LDAPS, GC, ADWS, WinRM), LDAP rootDSE (naming context and functional levels), CLDAP over UDP 389, LDAPS/GC TLS handshake, DC NTP, and **clock skew** (Kerberos fails above 5 minutes).
  - **TCP port checks:** lists and ranges.
- **Traceroute.** MTR-style multi-round tracing with ICMP, UDP or TCP SYN probes. Per-hop loss, best/avg/worst/stdev, reverse DNS, address classification and ECMP detection. Includes a **visual hop map**.
- **Network map.** Merges every stored trace into one topology, so you can see shared routers and where paths diverge.
- **Reports.** Pass/warn/fail statistics, throughput and latency trends, per-server averages and a drill-down into every stored result. Export as CSV, JSON, a branded HTML report (with active alerts and monitors), or print to PDF.

It needs only Python 3 and Flask; every protocol is implemented with the standard library. The UI loads nothing from the internet, so it works on isolated networks.

| Dashboard | Monitor detail |
|---|---|
| ![Dashboard](docs/dashboard.png) | ![Monitor](docs/monitor.png) |
| **HTTP timing** | **Alert rules** |
| ![HTTP](docs/http.png) | ![Rules](docs/alert-rules.png) |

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
| `--agent-token TOKEN` | Let a central portal run tests on this probe (Bearer token, 16+ chars) |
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

## Distributed agents

```
                 [Central portal]  ── REST + Bearer token ──>  [Agent: branch A]  [Agent: branch B] ...
```

1. On each branch probe: `sudo netprobe --port 8080 --listen 5210 --agent-token <long random token>` (use `--cert/--key` too).
2. In the central portal, go to **Manage → Agents → Add agent**, enter `http(s)://<agent>:8080` and the same token (the page can generate one). Press **Check**.
3. Every test page now has a **Run from** selector, and monitors can be pinned to an agent. Results are stored centrally and tagged with the agent's name.

## Reading results

- **QoS:** "re-marked 46 → 0" means EF was bleached somewhere on the forward path. The far end replies with the DSCP it *received*, so the return path column shows whether the return direction keeps that value.
- **Traceroute:** loss that appears at one hop but not at later hops is usually the router rate-limiting its own ICMP replies. It is shown as *(rate-limited)*, and hop colours use the loss that persists towards the destination.
- **MOS** is an E-model (ITU-T G.107) estimate for a G.711 call from latency, jitter and loss: 4.3+ excellent, 4.0 good, 3.6 fair, below 3.1 poor.
- **Path MTU** below 1500 is normal across tunnels; if the test reports a *black hole*, clamp TCP MSS on the tunnel interface.
- **Route changed** alerts compare complete (destination reached) traces only, and ignore hops that simply did not answer.
- **RADIUS:**
  - *Timeout*: ISE doesn't know this probe as a network device, or UDP 1812 is blocked.
  - *Shared secret mismatch*: the response authenticator failed to verify.
  - *Access-Reject*: the server and secret are fine, so look at the policy set or identity store.

## Native protocol

TCP and UDP tests use a small header (`NPRB` magic). UDP probes carry a sequence number and a send timestamp, from which the receiver computes RFC 3550 jitter, loss and reordering. It also reads the received TOS byte of every packet (`IP_RECVTOS`), which is how DSCP preservation is measured. See `netprobe/perf.py`.

## Security notes

- Only use the tool on networks you are authorised to test.
- Use `--auth` and `--cert/--key` when the portal is reachable by others.
- Use `--auth` and `--cert/--key` on agents too; the agent token gives full test control of that probe.
- RADIUS secrets and passwords are never stored in results: they are redacted.
- Monitors must keep their parameters (including a RADIUS secret, if any) so they can run again. They live in the SQLite database, which is created with permissions 600. Use a dedicated test account and secret for RADIUS monitors.

## Legal

AST-IP NetProbe is proprietary software and the exclusive property of AST-IP Solutions Inc. It is provided "as is", without warranty of any kind. See [LICENSE](LICENSE). Third-party components (Python, Flask, iperf3, traceroute) remain under their own licenses.
