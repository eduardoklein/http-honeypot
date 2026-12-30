#!/bin/sh
# Run as root on a fresh Ubuntu 24.04 VM, from the project folder.
set -eu
id honeypot >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin honeypot
command -v nft >/dev/null || { apt-get update && apt-get install -y nftables; }
install -d /opt/honeypot
install -m 644 honeypot.py report.py deploy/egress.nft /opt/honeypot/
install -m 755 deploy/publish.sh /opt/honeypot/
install -m 644 deploy/honeypot.service deploy/honeypot-publish.service deploy/honeypot-publish.timer /etc/systemd/system/
command -v ufw >/dev/null && ufw allow 80/tcp
systemctl daemon-reload
systemctl enable honeypot
systemctl restart honeypot
sleep 2
systemctl is-active honeypot
