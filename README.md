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
- **Bandwidth testing.** Choose client or server role in the browser. TCP or UDP; upload, download or **both directions at once**; up to 128 parallel streams spread over a **range of ports** (e.g. 5210-5217); UDP target bandwidth or **flood mode**, which sends as fast as the probe and NIC allow to saturate a link and measure what it really delivers; datagram size, socket buffers, DSCP marking. Per-stream and per-port results. Flood traffic is only ever sent to a NetProbe listener that answers a handshake first, so it cannot be aimed at an arbitrary host.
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
  - **DHCP:** asks DHCP servers directly as a relay agent (works across routed networks), or broadcasts a DISCOVER on a local interface to test the VLAN's `ip helper-address` path. Optionally completes the lease (REQUEST/ACK, then RELEASE). Decodes the options (router, DNS, option 150 TFTP for phones, option 43 Cisco WLC list…), checks required options are present and flags **multiple or rogue DHCP servers**.
  - **Syslog:** sends test messages (RFC 5424 or 3164, any facility/severity, DSCP) over UDP, TCP or TLS with a unique search token; detects closed ports.
  - **SNMP:** GET (system group or any OIDs) and WALK with v1/v2c, **SNMPv3 engine discovery without credentials** (proves the agent is reachable and identifies the vendor), and test traps or confirmed INFORMs to a trap receiver.
  - **TACACS+:** ASCII or PAP login against ISE / any TACACS+ server, then shell authorization (returns e.g. `priv-lvl=15`). Tells a wrong shared key apart from rejected credentials.
  - **SIP / voice:** OPTIONS ping, REGISTER, or a **full call with RTP media** (G.711, 20 ms packets, EF): MOS, loss, jitter, round trip, and the DSCP the media arrived with in each direction. Detects NAT, **SIP ALGs that rewrite SDP** and DSCP re-marking of signalling and media.
  - **TCP port checks:** lists and ranges.
- **Service simulator.** Make a probe answer like the real services, so you can prove routing, ACLs, firewall rules, NAT and QoS end to end before the servers exist (or without touching production ones): DNS (A/SRV/NXDOMAIN, UDP and TCP), NTP (stratum 1), RADIUS/ISE (PAP, MAB, Status-Server, accounting, VLAN attributes, shared-secret check), printing (JetDirect/PJL, LPD, IPP), an Active Directory DC (SRV records, LDAP/CLDAP rootDSE, LDAPS/GC TLS, Kerberos/RPC/SMB/WinRM ports), HTTP/HTTPS, DHCP (relayed requests only by default, with options 3/6/15/43/150), a syslog collector (UDP, TCP, TLS), an SNMP v1/v2c agent with a trap/inform receiver, TACACS+ (ASCII/PAP login, shell authorization, accounting), a SIP registrar that answers calls with an **RTP echo** (reflecting the DSCP each packet arrived with), and any extra TCP ports. It logs every request with the client address and the DSCP it arrived with. Start it from the portal (locally or on a remote agent) or with `--simulate`.
- **Traceroute.** MTR-style multi-round tracing with ICMP, UDP or TCP SYN probes. Per-hop loss, best/avg/worst/stdev, reverse DNS, address classification and ECMP detection. Includes a **visual hop map**.
- **Network map.** Merges every stored trace into one topology, so you can see shared routers and where paths diverge.
- **PCAP analyzer.** Upload a capture (pcap, pcapng, gzip; Ethernet, VLAN/QinQ, Linux cooked, raw IP) or capture live on a probe with tcpdump. NetProbe breaks it down by application, conversation, host and DSCP, draws a **network map** of the hosts by hop distance (from IP TTLs, with routers inferred from shared MAC addresses), and lists **likely problems with evidence**: TCP retransmissions, unanswered or refused connections, zero windows, reduced MSS, DNS failures and latency, ICMP unreachables, duplicate IP addresses, unanswered ARP, cleartext protocols (Telnet, FTP, HTTP basic auth…), old TLS versions and voice/RTP not marked EF. Capture files are deleted after analysis; only the findings are kept.
- **AI integration** (optional, off by default):
  - **AI agent connection (MCP).** NetProbe is a Model Context Protocol server at `/mcp` (Streamable HTTP, bearer token). Claude Code, Claude Desktop or your own agent can list results, alerts, monitors and agents and, if you allow it, run tests, including from remote agents.
  - **Built-in AI assistant (Claude).** "Ask AI about this result" on every result explains what it shows and what to check next. The **AI assistant** page answers questions in plain language using NetProbe's data and, if allowed, by running tests.
  - Guard rails: AI-started bandwidth tests are capped at 30 s and 16 streams, captures at 60 s; **flood tests are always refused for AI**. Every AI tool call is shown in an activity log.
- **Reports.** Pass/warn/fail statistics, throughput and latency trends, per-server averages and a drill-down into every stored result. Export as CSV, JSON, a branded HTML report (with active alerts and monitors), or print to PDF.

It needs only Python 3 and Flask; every protocol is implemented with the standard library. The UI loads nothing from the internet, so it works on isolated networks.

| Dashboard | Monitor detail |
|---|---|
| ![Dashboard](docs/dashboard.png) | ![Monitor](docs/monitor.png) |
| **HTTP timing** | **Alert rules** |
| ![HTTP](docs/http.png) | ![Rules](docs/alert-rules.png) |
| **Bandwidth: UDP flood over 8 ports** | **Service simulator** |
| ![Flood](docs/bandwidth-flood.png) | ![Simulator](docs/simulator.png) |
| **SIP call with RTP media test** | **DHCP through a relay** |
| ![SIP](docs/sip-call.png) | ![DHCP](docs/dhcp.png) |
| **PCAP analyzer** | **AI & integrations** |
| ![PCAP](docs/pcap.png) | ![AI](docs/ai-integrations.png) |

## Install (Kali)

```bash
git clone https://github.com/astips9109/astips-netprobe.git
cd astips-netprobe
sudo ./install.sh              # installs deps, /opt/netprobe and the `netprobe` command
sudo ./install.sh --service    # ...and runs it as a systemd service (config: /etc/default/netprobe)
sudo ./install.sh --with-ai    # ...and the Anthropic SDK for the built-in AI assistant (in /opt/netprobe/venv)
```

Options can be combined: `sudo ./install.sh --service --with-ai`.

Or run it from the source folder:

```bash
sudo apt install python3-flask iperf3 traceroute tcpdump openssl
sudo python3 app.py --listen 5210
```

Then browse to `http://<kali-ip>:8080`.

### Options

| Flag | Meaning |
|---|---|
| `--port 8080` / `--host 0.0.0.0` | Portal address |
| `--listen 5210` | Start the TCP+UDP test listener (server role) at startup. Ranges work: `--listen 5210-5217` |
| `--server-only --listen 5210` | Headless far-end endpoint: no portal, like `iperf3 -s` |
| `--auth user:pass` | HTTP basic auth on the portal (or set `NETPROBE_AUTH`) |
| `--agent-token TOKEN` | Let a central portal run tests on this probe (Bearer token, 16+ chars) |
| `--cert cert.pem --key key.pem` | Serve the portal over HTTPS |
| `--db path` | SQLite results database (default `data/netprobe.db`) |
| `--simulate dns,ntp,radius,print,ad,http` | Start the service simulator (`all` for every service) |
| `--sim-domain corp.example.com` | Domain the simulated DNS/DC serves |
| `--sim-radius-secret S` | RADIUS shared secret for the simulator (better: set `NETPROBE_SIM_SECRET`) |
| `--sim-radius-user user:pass` / `--sim-vlan 120` | Only accept this RADIUS user; VLAN returned on Access-Accept |
| `--sim-tcp 22,3389,8000-8010` | Extra TCP ports the simulator accepts |
| `--sim-snmp-community C` | SNMP community the simulated agent answers (better: set `NETPROBE_SIM_SNMP_COMMUNITY`) |
| `--sim-opt dhcp_KEY=VALUE` | DHCP simulator settings (repeatable): `dhcp_pool=10.9.0.100-10.9.0.150`, `dhcp_router`, `dhcp_dns`, `dhcp_option150=10.0.0.5`, `dhcp_option43=10.0.0.20` (WLC list) or `0x…` hex, `dhcp_mode=local` + `dhcp_interface=eth1` |
| `--update-repo OWNER/REPO` | GitHub repository the update checker looks in (default `astips9109/astips-netprobe`) |
| `--mcp-token T` | Enable the MCP endpoint with this token, 24+ chars (better: set `NETPROBE_MCP_TOKEN`, or generate one in the portal) |

Run as root (or with `CAP_NET_RAW`) for native ICMP and parallel traceroute. Without root, ICMP and traceroute fall back to the system `ping` / `traceroute`.

## Typical setup

```
 [Kali A: portal, client] ---- network under test ---- [Kali B: netprobe --server-only --listen 5210]
```

1. On the far end, run `sudo netprobe --server-only --listen 5210`. Alternatively, open its portal and go to **Bandwidth → Server → Start listener**.
2. On the near end, go to **Bandwidth → Client**, enter the far end's IP, choose TCP/UDP and a DSCP value, and run.
3. **QoS / DSCP** uses the same listener. Open TCP and UDP on the port in any firewall along the path.
4. To test against an existing iperf3 server, choose the **iperf3** engine (default port 5201).
5. To **flood** a link: start the far end with a port range (`--listen 5210-5217`), then on the client choose UDP, *Maximum (flood the link)*, ports `5210-5217` and e.g. 8 streams. The *received* rate is the capacity the path delivered; loss is expected once the link is saturated. Run floods in a maintenance window.
6. To test **services without the real servers**, run the simulator on the far end (`sudo NETPROBE_SIM_SECRET=<secret> netprobe --server-only --simulate all --sim-domain corp.example.com`, or **Service simulator** in its portal), then point the **Service tests** at the far end's address. Only run the simulator on test networks: it answers every DNS name and accepts RADIUS logins. The shared secret (`NETPROBE_SIM_SECRET`) is used for both RADIUS and TACACS+.
7. **DHCP through a relay:** on the far end, simulate DHCP (relayed-only is the default); on the near end's VLAN gateway, point `ip helper-address` at the far end; then run **Service tests → DHCP → Broadcast on a local interface** from a probe on that VLAN. Or test the server directly with **Ask DHCP server(s) directly**.
8. **Voice path:** simulate SIP + RTP echo on the far end, then run **Service tests → SIP / Voice → Call + RTP media test**. You get MOS/loss/jitter and see whether EF and CS3 markings survive in each direction, and whether a SIP ALG rewrites the call setup.

## AI agents and the AI assistant

**Connect an AI agent (MCP).** In **Manage → AI & integrations**, press *Generate a new token* (shown once), then add the server to your agent. For Claude Code:

```bash
claude mcp add --transport http netprobe https://<probe>:8080/mcp --header "Authorization: Bearer <token>"
```

Tools: `get_probe_info`, `list_results`, `get_result`, `list_alerts`, `list_monitors`, `list_agents`, and `run_test` (only when *Allow AI to run tests* is on). Serve the portal over HTTPS (`--cert/--key`) when agents connect over the network.

**Built-in assistant.** Install with `--with-ai`, then in **AI & integrations** tick *Enable AI analysis*, and paste a Claude API key from the Claude Console (or set `ANTHROPIC_API_KEY` in `/etc/default/netprobe`). The default model is `claude-opus-5-5`; if a request is declined by the model's safety checks, the API retries it on a fallback model automatically.

**Privacy.** Nothing is sent to an AI service unless AI is enabled and someone asks a question or presses *Ask AI*. Then the result data involved (host names, IP addresses, test details) is sent to Anthropic's API with your key. RADIUS secrets, passwords and tokens are masked first. The API key is stored on the probe and is never returned by the portal's API.

## Distributed agents

```
                 [Central portal]  ── REST + Bearer token ──>  [Agent: branch A]  [Agent: branch B] ...
```

1. On each branch probe: `sudo netprobe --port 8080 --listen 5210 --agent-token <long random token>` (use `--cert/--key` too).
2. In the central portal, go to **Manage → Agents → Add agent**, enter `http(s)://<agent>:8080` and the same token (the page can generate one). Press **Check**.
3. Every test page now has a **Run from** selector, and monitors can be pinned to an agent. Results are stored centrally and tagged with the agent's name.

## Software updates

**Manage → Software update** shows the installed and latest versions, what changed, and an **Update** button. A **NEW** badge appears in the sidebar when a newer version is out.

- **Where versions come from:** the latest GitHub release of the repository. While no release is published, the version on the `main` branch is used, pinned to the exact commit that was checked.
- **Automatic check:** once a day (first check a minute after start). It contacts only GitHub and sends nothing about the probe. Turn it off on the same page.
- **What an update does:**
  1. Downloads the exact release or commit that was checked.
  2. Checks that the archive is NetProbe, that the version is newer, and that the new version starts on this probe.
  3. Backs up the running version to `data/updates/`. The last 3 backups are kept.
  4. Replaces the program files and restarts NetProbe in place. Under systemd the service stays up.

  Results, settings, certificates and the database are never touched. If any step fails, the running version is left as it was.
- **Restoring:** **Previous versions → Restore** goes back to a backup.
- **Offline probes:** upload a release archive (GitHub's *Source code (tar.gz)* or *zip*) under **Offline upgrade**. Because an upload installs code, it is accepted only when the portal has a login (`--auth`), from the probe itself, or from a central portal using the agent token.
- **Agents:** the page lists every agent's version. **Update** has the central portal download the release once and send it to the agent, so branch probes don't need internet access. Agents must already run v2.1.0 or later; update older ones once on the probe itself.
- **Git checkouts:** a probe run from a `git clone` updates with `git pull --ff-only`. Local changes must be committed or discarded first.
- **Requirements:**
  - Tests in progress must finish before an update starts.
  - In-place updates need NetProbe to run as root, or as the owner of its install folder (`/opt/netprobe`).

To publish a version: bump `__version__` in `netprobe/__init__.py`, push, and create a GitHub release tagged `v<version>`. The release notes are shown on the update page.

![Software update](docs/update.png)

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
- The MCP token is stored only as a hash. Revoke it in **AI & integrations** to cut off every connected agent.
- The simulator's RADIUS/TACACS+ secret and SNMP community are held in memory only and never logged.
- The simulated DHCP server answers only relayed requests unless you name a local interface, so it cannot hand out addresses on its own segment by accident.
- The simulated RTP echo answers only addresses that set up a SIP call.
- DHCP tests and the DHCP simulator need root (ports 67/68).
- Updates are downloaded over HTTPS from GitHub only. Offline uploads install code, so protect the portal with `--auth`.
- Flood mode can congest production links: only run it in agreed maintenance windows.
- Monitors must keep their parameters (including a RADIUS secret, if any) so they can run again. They live in the SQLite database, which is created with permissions 600. Use a dedicated test account and secret for RADIUS monitors.

## Legal

AST-IP NetProbe is proprietary software and the exclusive property of AST-IP Solutions Inc. It is provided "as is", without warranty of any kind. See [LICENSE](LICENSE). Third-party components (Python, Flask, iperf3, traceroute, tcpdump, OpenSSL, the Anthropic SDK) remain under their own licenses.
