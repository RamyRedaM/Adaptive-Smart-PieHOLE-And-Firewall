#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
# Smart PieHOLE: put the Raspberry Pi 5 in-line as a transparent firewall bridge.
#
#   ISP router  ──(built-in Ethernet)──  [ Pi 5 : br0 ]  ──(USB 3 Gigabit adapter)──  Wi-Fi AP / switch  ── devices
#
# The router keeps doing DHCP and NAT. The Pi keeps ONE IP address (on br0) and filters every frame
# that crosses it, so MAC blocks are real layer-2 drops and devices cannot bypass the Pi's DNS.
#
# Usage:
#   sudo tools/setup-bridge.sh <uplink-if> <lan-if> <pi-ip/prefix> <gateway>
#   sudo tools/setup-bridge.sh eth0 eth1 192.168.1.2/24 192.168.1.1
#   sudo tools/setup-bridge.sh --revert            # back to a normal single-port setup
#
# Run it from a keyboard/monitor or be ready to reconnect over SSH to the same IP afterwards.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run with sudo"; exit 1; }
command -v nmcli >/dev/null || { echo "NetworkManager (nmcli) is required (default on Raspberry Pi OS Bookworm)"; exit 1; }

if [[ "${1:-}" == "--revert" ]]; then
  for c in $(nmcli -t -f NAME con show | grep -E '^br0(-|$)'); do nmcli con delete "$c" || true; done
  for c in $(nmcli -t -f NAME,TYPE con show | awk -F: '$2=="802-3-ethernet"{print $1}'); do
    nmcli con mod "$c" connection.autoconnect yes || true
  done
  nmcli con up "$(nmcli -t -f NAME,TYPE con show | awk -F: '$2=="802-3-ethernet"{print $1; exit}')" || true
  echo "Bridge removed. Switch the Firewall page back to DNS mode."
  exit 0
fi

UP=${1:?uplink interface, e.g. eth0}; LAN=${2:?LAN interface, e.g. eth1}
ADDR=${3:?Pi address with prefix, e.g. 192.168.1.2/24}; GW=${4:?gateway, e.g. 192.168.1.1}

echo "Interfaces on this Pi:"; ip -br link | grep -v '^lo'
for i in "$UP" "$LAN"; do ip link show "$i" >/dev/null 2>&1 || { echo "Interface $i not found"; exit 1; }; done
[[ "$UP" != "$LAN" ]] || { echo "uplink and LAN must be different ports"; exit 1; }

apt-get install -y -q nftables >/dev/null

echo "==> Creating bridge br0 = $UP + $LAN, address $ADDR, gateway $GW"
for c in $(nmcli -t -f NAME con show | grep -E '^br0(-|$)'); do nmcli con delete "$c" || true; done
nmcli con add type bridge ifname br0 con-name br0 bridge.stp no \
     ipv4.method manual ipv4.addresses "$ADDR" ipv4.gateway "$GW" ipv4.dns 1.1.1.1 ipv6.method auto >/dev/null
nmcli con add type bridge-slave ifname "$UP" master br0 con-name "br0-$UP" >/dev/null
nmcli con add type bridge-slave ifname "$LAN" master br0 con-name "br0-$LAN" >/dev/null

# stop old per-port profiles from grabbing the ports again
while IFS=: read -r name dev; do
  if [[ "$dev" == "$UP" || "$dev" == "$LAN" ]] && [[ "$name" != br0* ]]; then
    nmcli con mod "$name" connection.autoconnect no || true
  fi
done < <(nmcli -t -f NAME,DEVICE con show)

echo "==> Activating (SSH may drop for a few seconds, reconnect to ${ADDR%/*})"
nohup bash -c "sleep 1; nmcli con up br0; nmcli con up br0-$UP; nmcli con up br0-$LAN" >/tmp/setup-bridge.log 2>&1 &
sleep 8
ip -br addr show br0 || true
echo
echo "Done. Next:"
echo "  1. Plug the Wi-Fi access point / switch into $LAN, the router into $UP."
echo "  2. Admin console -> Firewall -> select 'Bridge mode'."
echo "  3. Check: sudo nft list table bridge piehole"
