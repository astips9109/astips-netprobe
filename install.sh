#!/usr/bin/env bash
# NetProbe installer for Kali / Debian / Ubuntu.
#   sudo ./install.sh            install to /opt/netprobe + `netprobe` command
#   sudo ./install.sh --service  also install and start the systemd service
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo $0 $*"; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST=/opt/netprobe

echo "[*] installing packages"
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-flask iperf3 traceroute iputils-ping iproute2

echo "[*] copying to $DEST"
mkdir -p "$DEST/data"
cp -r "$SRC/app.py" "$SRC/netprobe" "$SRC/static" "$SRC/requirements.txt" "$DEST/"
chmod 700 "$DEST/data"

cat > /usr/local/bin/netprobe <<'WRAP'
#!/bin/sh
exec /usr/bin/python3 /opt/netprobe/app.py "$@"
WRAP
chmod 755 /usr/local/bin/netprobe

if [ ! -f /etc/default/netprobe ]; then
  cat > /etc/default/netprobe <<'CFG'
# Arguments for the NetProbe service. Examples:
#   --port 8080 --listen 5210 --auth admin:ChangeMe
#   --cert /etc/netprobe/cert.pem --key /etc/netprobe/key.pem
NETPROBE_ARGS="--port 8080 --listen 5210"
CFG
fi

if [ "${1:-}" = "--service" ]; then
  cp "$SRC/netprobe.service" /etc/systemd/system/netprobe.service
  systemctl daemon-reload
  systemctl enable --now netprobe
  echo "[+] service started: systemctl status netprobe"
fi
echo "[+] done. Run:  sudo netprobe --listen 5210   then browse to http://<this-host>:8080"
