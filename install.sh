#!/usr/bin/env bash
# AST-IP NetProbe installer for Kali / Debian / Ubuntu.
# Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved. Proprietary and confidential.
#   sudo ./install.sh            install to /opt/netprobe + `netprobe` command
#   sudo ./install.sh --service  also install and start the systemd service
#   sudo ./install.sh --with-ai  also install the Anthropic SDK (built-in AI assistant) in a venv
#   Options can be combined: sudo ./install.sh --service --with-ai
set -euo pipefail
SERVICE=0; WITH_AI=0
for arg in "$@"; do
  case "$arg" in
    --service) SERVICE=1 ;;
    --with-ai) WITH_AI=1 ;;
    *) echo "unknown option: $arg"; exit 1 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo $0 $*"; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST=/opt/netprobe

echo "[*] installing packages"
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-flask python3-venv iperf3 traceroute iputils-ping iproute2 tcpdump openssl

echo "[*] copying to $DEST"
mkdir -p "$DEST/data"
cp -r "$SRC/app.py" "$SRC/netprobe" "$SRC/static" "$SRC/requirements.txt" "$SRC/LICENSE" "$DEST/"
chmod 700 "$DEST/data"

if [ "$WITH_AI" = 1 ]; then
  echo "[*] installing the Anthropic SDK into $DEST/venv (AI assistant)"
  python3 -m venv --system-site-packages "$DEST/venv"
  "$DEST/venv/bin/pip" install -q --disable-pip-version-check --upgrade anthropic
fi

cat > /usr/local/bin/netprobe <<'WRAP'
#!/bin/sh
PY=/usr/bin/python3
[ -x /opt/netprobe/venv/bin/python3 ] && PY=/opt/netprobe/venv/bin/python3
exec "$PY" /opt/netprobe/app.py "$@"
WRAP
chmod 755 /usr/local/bin/netprobe

if [ ! -f /etc/default/netprobe ]; then
  umask 077
  cat > /etc/default/netprobe <<'CFG'
# Arguments for the NetProbe service. Examples:
#   --port 8080 --listen 5210 --auth admin:ChangeMe
#   --cert /etc/netprobe/cert.pem --key /etc/netprobe/key.pem
#   --agent-token <random 32+ chars>      (let a central portal run tests here)
#   --listen 5210-5217                    (port range for multi-port bandwidth tests)
#   --simulate dns,ntp,radius --sim-domain corp.example.com   (service simulator)
# Secrets go in variables, not arguments (arguments are visible in `ps`):
#   NETPROBE_SIM_SECRET=<radius shared secret for the simulator>
#   NETPROBE_MCP_TOKEN=<24+ chars, lets AI agents connect to /mcp>
#   ANTHROPIC_API_KEY=<Claude API key, for the built-in AI assistant>
NETPROBE_ARGS="--port 8080 --listen 5210"
CFG
fi

if [ "$SERVICE" = 1 ]; then
  cp "$SRC/netprobe.service" /etc/systemd/system/netprobe.service
  systemctl daemon-reload
  systemctl enable netprobe
  systemctl restart netprobe
  echo "[+] service started: systemctl status netprobe"
fi
echo "[+] AST-IP NetProbe installed. (c) 2026 AST-IP Solutions Inc. - authorized use only."
echo "[+] done. Run:  sudo netprobe --listen 5210   then browse to http://<this-host>:8080"
