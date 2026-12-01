#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
# Smart PieHOLE firewall self-test (safe on a live system).
# Builds a throw-away virtual network: client --veth-- [br-ph bridge + nftables] --veth-- router
# in separate network namespaces, then checks that MAC blocking and DNS enforcement really drop packets.
# Uses its own nft table (piehole_selftest) scoped to the test bridge, so your real br0 is never touched.
# Usage:  sudo tools/firewall_selftest.sh            (run from the project folder)
set -e
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
DIR="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
cleanup(){ ip netns del phc 2>/dev/null || true; ip netns del phr 2>/dev/null || true; ip link del br-ph 2>/dev/null || true; nft delete table bridge piehole_selftest 2>/dev/null || true; }
cleanup
ip netns add phc; ip netns add phr
ip link add br-ph type bridge; ip link set br-ph up
ip link add vc type veth peer name vc-br; ip link add vr type veth peer name vr-br
ip link set vc netns phc; ip link set vr netns phr
ip link set vc-br master br-ph up; ip link set vr-br master br-ph up
ip -n phc link set vc address 66:2f:9e:01:b2:7c up; ip -n phc addr add 10.9.0.50/24 dev vc
ip -n phr link set vr up; ip -n phr addr add 10.9.0.1/24 dev vr; ip -n phr link set lo up
cd "$DIR"
"${PY:-python3}" -c "from piehole.firewall import render; print(render([], [], '10.9.0.2', ports=('vc-br', 'vr-br'), table='piehole_selftest'))" | nft -f -
ip netns exec phc ping -c1 -W1 10.9.0.1 >/dev/null && echo "1) no block      : client -> router ping OK"
"${PY:-python3}" -c "from piehole.firewall import render; print(render(['66:2f:9e:01:b2:7c'], [], '10.9.0.2', ports=('vc-br', 'vr-br'), table='piehole_selftest'))" | nft -f -
ip -n phc neigh flush all; ip -n phr neigh flush all
if ip netns exec phc ping -c1 -W1 10.9.0.1 >/dev/null; then echo "2) MAC blocked   : ping STILL WORKS (FAIL)"; else echo "2) MAC blocked   : client -> router ping DROPPED (PASS)"; fi
"${PY:-python3}" -c "from piehole.firewall import render; print(render([], [], '10.9.0.2', ports=('vc-br', 'vr-br'), table='piehole_selftest'))" | nft -f -
ip -n phc neigh flush all; ip -n phr neigh flush all
if ip netns exec phc ping -c2 -W2 10.9.0.1 >/dev/null; then echo "3) MAC unblocked : ping OK again (PASS)"; else echo "3) MAC unblocked : still dropped (FAIL)"; fi
# DNS bypass: client tries DNS to the 'router' (not the Pi) -> must be dropped
ip netns exec phr timeout 3 python3 -c "
import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('10.9.0.1',53)); s.settimeout(2.5)
try: d,a=s.recvfrom(512); s.sendto(d,a); print('   router got DNS query')
except Exception: print('   router saw no DNS query')" &
sleep 0.5
if ip netns exec phc python3 -c "
import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1.5); s.sendto(b'x',('10.9.0.1',53)); s.recvfrom(512)" 2>/dev/null
then echo "4) DNS to non-Pi : got through (FAIL)"; else echo "4) DNS to non-Pi : DROPPED, device must use the Pi (PASS)"; fi
wait
nft list table bridge piehole_selftest | grep -E "counter" | sed 's/^\s*/   /' | head -4
cleanup
