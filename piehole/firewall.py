# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""Network firewall: MAC blocking and DNS-bypass prevention.

Two enforcement modes:

  dns     (default, no extra hardware)
          The Pi is only the DNS server. A blocked MAC gets 0.0.0.0 for every name, apps are
          blocked by name. Works for normal devices; a determined user can bypass it with a
          hard-coded DNS server or a direct IP connection.

  bridge  (recommended for a real firewall)
          The Pi 5 sits in-line as a transparent layer-2 bridge (br0 = built-in Ethernet +
          USB 3 Gigabit adapter) between the router and the Wi-Fi access point / switch.
          nftables (bridge family) then:
            - drops ALL frames from/to blocked MAC addresses (no DHCP, no internet, no LAN)
            - drops DNS (53) and DNS-over-TLS (853) to any server except the Pi
            - drops DNS-over-HTTPS/QUIC to well-known public resolvers
          so devices cannot get around app blocks or curfews.
"""
import json
import logging
import shutil
import subprocess
import threading
import time

log = logging.getLogger("piehole.firewall")
TABLE = "piehole"

# Public resolvers that offer DNS-over-HTTPS / DNS-over-QUIC (blocked on 443 in bridge mode)
DOH_V4 = ["1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", "8.8.8.8", "8.8.4.4",
          "9.9.9.9", "149.112.112.112", "9.9.9.10", "9.9.9.11", "208.67.222.222", "208.67.220.220",
          "94.140.14.14", "94.140.15.15", "45.90.28.0/24", "45.90.30.0/24", "185.228.168.0/24",
          "194.242.2.0/24", "76.76.2.0/24", "76.76.10.0/24"]
DOH_V6 = ["2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844",
          "2620:fe::fe", "2620:fe::9", "2620:119:35::35", "2620:119:53::53", "2a10:50c0::ad1:ff",
          "2a10:50c0::ad2:ff"]


def _set(items):
    return "{ " + ", ".join(items) + " }" if items else ""


def render(macs, exempt, pi_ip, enforce_dns=True, block_doh=True, ports=(), table=TABLE):
    """Return a complete nftables script for the bridge table (idempotent: deletes then recreates).
    If `ports` (bridge member interfaces) is given, rules only apply to frames entering those ports."""
    macs = sorted({m.lower() for m in macs})
    exempt = sorted({m.lower() for m in exempt})
    L = [f"table bridge {table}", f"delete table bridge {table}", f"table bridge {table} {{"]
    L.append(f"  set blocked_macs {{ type ether_addr; {'elements = ' + _set(macs) + ';' if macs else ''} }}")
    L.append(f"  set exempt_macs {{ type ether_addr; {'elements = ' + _set(exempt) + ';' if exempt else ''} }}")
    L.append(f"  set doh_v4 {{ type ipv4_addr; flags interval; elements = {_set(DOH_V4)}; }}")
    L.append(f"  set doh_v6 {{ type ipv6_addr; flags interval; elements = {_set(DOH_V6)}; }}")
    L.append("  chain forward {")
    L.append("    type filter hook forward priority 0; policy accept;")
    if ports:
        L.append(f'    iifname != {{ {", ".join(chr(34) + p + chr(34) for p in ports)} }} accept')
    L.append('    ether saddr @blocked_macs counter drop comment "mac-block-out"')
    L.append('    ether daddr @blocked_macs counter drop comment "mac-block-in"')
    L.append("    ether saddr @exempt_macs accept")
    if enforce_dns and pi_ip:
        L.append(f'    ip daddr != {pi_ip} udp dport 53 counter drop comment "dns-bypass"')
        L.append(f'    ip daddr != {pi_ip} tcp dport {{ 53, 853 }} counter drop comment "dns-bypass"')
        L.append('    ip6 nexthdr { udp, tcp } th dport { 53, 853 } counter drop comment "dns-bypass-v6"')
    if block_doh:
        L.append('    ip daddr @doh_v4 th dport { 443, 853 } counter drop comment "doh"')
        L.append('    ip6 daddr @doh_v6 th dport { 443, 853 } counter drop comment "doh"')
    L.append("  }")
    L.append("  chain input {")
    L.append("    type filter hook input priority 0; policy accept;")
    if ports:
        L.append(f'    iifname != {{ {", ".join(chr(34) + p + chr(34) for p in ports)} }} accept')
    L.append('    ether saddr @blocked_macs counter drop comment "mac-block-pi"')
    L.append("  }")
    L.append("}")
    return "\n".join(L) + "\n"


class Firewall:
    def __init__(self, cfg, engine, db, resolver=None):
        self.cfg, self.engine, self.db, self.resolver = cfg, engine, db, resolver
        self.active = set()
        self.last_applied = 0
        self.last_error = ""
        self.lock = threading.Lock()
        engine.listeners.append(lambda ev, d: self.refresh(force=True) if ev == "list" else None)

    @property
    def fc(self):
        return self.cfg.firewall

    @property
    def nft(self):
        return shutil.which("nft") or ("/usr/sbin/nft" if shutil.os.path.exists("/usr/sbin/nft") else None)

    def pi_ip(self):
        if self.fc.pi_ip:
            return self.fc.pi_ip
        from .hardware import local_ip
        ip = local_ip()
        return ip if ip and ip[0].isdigit() else ""

    def bridge_ports(self):
        import os
        try:
            return sorted(os.listdir(f"/sys/class/net/{self.fc.bridge}/brif"))
        except OSError:
            return []

    def refresh(self, force=False):
        """Recompute which MAC blocks are active now (schedules) and enforce them."""
        with self.lock:
            active = set(self.engine.policy.active_mac_blocks())
            changed = active != self.active
            self.active = active
            if changed and self.resolver:
                self.resolver.cache.clear()
            if self.fc.mode == "bridge" and (changed or force or not self.last_applied):
                self._apply()
            return changed

    def _apply(self):
        script = render(self.active, self.fc.exempt_macs, self.pi_ip(), self.fc.enforce_dns, self.fc.block_doh,
                        ports=self.bridge_ports())
        if not self.nft:
            self.last_error = "nft (nftables) is not installed"
            return False
        try:
            r = subprocess.run([self.nft, "-f", "-"], input=script, text=True, capture_output=True, timeout=10)
            if r.returncode:
                self.last_error = (r.stderr or r.stdout).strip()[:400]
                log.error("nft apply failed: %s", self.last_error)
                return False
            self.last_applied, self.last_error = int(time.time()), ""
            log.info("firewall applied: %d MAC(s) blocked", len(self.active))
            return True
        except Exception as e:
            self.last_error = str(e)
            return False

    def remove(self):
        if self.nft:
            subprocess.run([self.nft, "delete", "table", "bridge", TABLE], capture_output=True)

    def counters(self):
        if self.fc.mode != "bridge" or not self.nft:
            return {}
        try:
            r = subprocess.run([self.nft, "-j", "list", "table", "bridge", TABLE], capture_output=True, text=True, timeout=5)
            out = {}
            for item in json.loads(r.stdout).get("nftables", []):
                rule = item.get("rule")
                if not rule:
                    continue
                pk = next((e["counter"]["packets"] for e in rule.get("expr", []) if "counter" in e), 0)
                c = rule.get("comment", "")
                if c:
                    out[c] = out.get(c, 0) + pk
            return out
        except Exception:
            return {}

    def status(self):
        bridge_up = False
        try:
            with open(f"/sys/class/net/{self.fc.bridge}/operstate") as fh:
                bridge_up = fh.read().strip() in ("up", "unknown")
        except OSError:
            pass
        return {"mode": self.fc.mode, "bridge": self.fc.bridge, "bridge_up": bridge_up, "ports": self.bridge_ports(),
                "nft_available": bool(self.nft), "pi_ip": self.pi_ip(),
                "enforce_dns": self.fc.enforce_dns, "block_doh": self.fc.block_doh,
                "block_bypass": self.fc.block_bypass, "exempt_macs": self.fc.exempt_macs,
                "active_blocks": sorted(self.active), "last_applied": self.last_applied,
                "last_error": self.last_error, "counters": self.counters()}

    def run(self, stop):
        self.refresh(force=True)
        while not stop.wait(20):
            try:
                self.refresh()
            except Exception:
                log.exception("firewall tick")
