#!/usr/bin/env bash
# ============================================================================
# Hunt OS - WireGuard Exit Node Provisioning Script (Ubuntu/Debian Cheap VPS)
# Run as root on a fresh Debian/Ubuntu VPS, then exchange public keys with Hunt OS.
# ============================================================================
set -euo pipefail

WAN_IFACE="${WAN_IFACE:-$(ip route show default | awk '/default/ {print $5; exit}')}"
WG_PORT="${WG_PORT:-51820}"
CLIENT_PUBKEY="${CLIENT_PUBKEY:-REPLACE_WITH_HUNT_OS_PUBKEY}"

echo "==> Installing WireGuard, nftables, and tcpdump (for external leak captures)..."
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y wireguard wireguard-tools nftables tcpdump

install -d -m 0700 /etc/wireguard
if [[ ! -f /etc/wireguard/server.key ]]; then
    wg genkey | tee /etc/wireguard/server.key | wg pubkey > /etc/wireguard/server.pub
    wg genpsk > /etc/wireguard/hunt_client.psk
    chmod 600 /etc/wireguard/server.key /etc/wireguard/hunt_client.psk
fi

SERVER_PRIVKEY="$(cat /etc/wireguard/server.key)"
SERVER_PUBKEY="$(cat /etc/wireguard/server.pub)"
CLIENT_PSK="$(cat /etc/wireguard/hunt_client.psk)"

sed -e "s|<VPS_PRIVATE_KEY>|${SERVER_PRIVKEY}|g" \
    -e "s|<HUNT_OS_CLIENT_PUBLIC_KEY>|${CLIENT_PUBKEY}|g" \
    -e "s|<HUNT_OS_PRESHARED_KEY>|${CLIENT_PSK}|g" \
    -e "s|<WAN_IFACE>|${WAN_IFACE}|g" \
    "$(dirname "$0")/wg0-server.conf.template" > /etc/wireguard/wg0.conf
chmod 600 /etc/wireguard/wg0.conf

systemctl enable --now wg-quick@wg0
ufw allow "${WG_PORT}/udp" 2>/dev/null || true

echo "==> WireGuard VPS ready on ${WAN_IFACE}:${WG_PORT}"
echo "    Server PublicKey : ${SERVER_PUBKEY}"
echo "    PresharedKey     : ${CLIENT_PSK}"
echo "==> Capture packets on VPS to audit for clearnet leaks:"
echo "    tcpdump -ni ${WAN_IFACE} -w vps_outside_capture.pcap 'not port 22'"
