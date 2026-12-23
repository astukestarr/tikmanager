#!/usr/bin/env bash
# TikManager Ubuntu Gateway installer. Generic: the server URL and enrol key are passed as arguments, never baked in.
#   curl -fsSL https://tm.example.com/gateway/install.sh | sudo bash -s -- --server https://tm.example.com --key tkg_...
# It installs WireGuard, generates two keypairs ON THIS BOX (private keys never leave it), registers the public keys with
# TikManager, and installs a systemd timer that pulls config and reports status every couple of minutes.
set -euo pipefail

SERVER="" KEY=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="${2:-}"; shift 2;;
    --key)    KEY="${2:-}";    shift 2;;
    *) shift;;
  esac
done
[[ -n "$SERVER" && -n "$KEY" ]] || { echo "Usage: install-gateway.sh --server <url> --key <tkg_...>"; exit 1; }
[[ $EUID -eq 0 ]] || { echo "Run with sudo."; exit 1; }
SERVER="${SERVER%/}"
case "$SERVER" in
  https://*|http://localhost*|http://127.0.0.1*) ;;
  *) echo "The server address must start with https:// - the gateway key would otherwise travel unencrypted."; exit 1;;
esac

# install dependencies with whatever package manager this distro has (Debian/Ubuntu, RHEL/Fedora/Rocky/Alma, openSUSE,
# Arch) - WireGuard tools, Python 3, curl, nftables, and the distro's own automatic-update helper. WireGuard's kernel
# module is in-tree on modern kernels, so only the userspace tools are needed.
command -v systemctl >/dev/null 2>&1 || { echo "This gateway needs systemd (systemctl); Alpine/OpenRC isn't supported."; exit 1; }
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y wireguard wireguard-tools python3 curl nftables unattended-upgrades >/dev/null
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y --setopt=install_weak_deps=False wireguard-tools python3 curl nftables dnf-automatic >/dev/null
elif command -v yum >/dev/null 2>&1; then
  yum install -y epel-release >/dev/null 2>&1 || true
  yum install -y wireguard-tools python3 curl nftables >/dev/null
elif command -v zypper >/dev/null 2>&1; then
  zypper --non-interactive install -y wireguard-tools python3 curl nftables >/dev/null
elif command -v pacman >/dev/null 2>&1; then
  pacman -Sy --noconfirm --needed wireguard-tools python curl nftables >/dev/null
else
  echo "No supported package manager found (need apt, dnf, yum, zypper or pacman)."; exit 1
fi

install -d -m 0700 /etc/tikmanager-gateway
install -d -m 0700 /etc/wireguard
umask 077
[[ -f /etc/tikmanager-gateway/mgmt.key ]]    || wg genkey > /etc/tikmanager-gateway/mgmt.key
[[ -f /etc/tikmanager-gateway/overlay.key ]] || wg genkey > /etc/tikmanager-gateway/overlay.key
MGMT_PUB=$(wg pubkey < /etc/tikmanager-gateway/mgmt.key)
OV_PUB=$(wg pubkey < /etc/tikmanager-gateway/overlay.key)

printf '{"server":"%s","key":"%s"}\n' "$SERVER" "$KEY" > /etc/tikmanager-gateway/config.json
chmod 600 /etc/tikmanager-gateway/config.json

# the gateway routes its overlay into the LAN, so it must forward - drop a sysctl.d file (works on minimal systems that
# have no /etc/sysctl.conf) and apply it now
echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-tikmanager-gateway.conf
sysctl -w net.ipv4.ip_forward=1 >/dev/null || true

curl -fsSL "$SERVER/gateway/agent.py" -o /usr/local/bin/tikmanager-gateway-agent.py
chmod 755 /usr/local/bin/tikmanager-gateway-agent.py

# first contact: hand TikManager the two public keys + this box's facts (private keys stay here)
python3 /usr/local/bin/tikmanager-gateway-agent.py --register --mgmt-pub "$MGMT_PUB" --overlay-pub "$OV_PUB"

cat > /etc/systemd/system/tikmanager-gateway.service <<'UNIT'
[Unit]
Description=TikManager Ubuntu Gateway agent (pull config, apply WireGuard, report status)
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /usr/local/bin/tikmanager-gateway-agent.py
UNIT
cat > /etc/systemd/system/tikmanager-gateway.timer <<'UNIT'
[Unit]
Description=Run the TikManager gateway agent every 2 minutes
[Timer]
OnBootSec=30
OnUnitActiveSec=120
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now tikmanager-gateway.timer
systemctl start tikmanager-gateway.service || true

echo "TikManager gateway installed. Approve it in TikManager under Devices > Ubuntu Gateways."
