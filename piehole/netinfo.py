# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""Network device discovery (ARP -> MAC, router PTR -> hostname) and Raspberry Pi system metrics."""
import glob
import logging
import os
import platform
import shutil
import socket
import struct
import threading
import time

from dnslib import DNSRecord

log = logging.getLogger("piehole.net")


def read_arp():
    out = {}
    try:
        with open("/proc/net/arp") as fh:
            next(fh)
            for line in fh:
                p = line.split()
                if len(p) >= 4 and p[2] != "0x0" and p[3] != "00:00:00:00:00:00":
                    out[p[0]] = p[3].lower()
    except OSError:
        pass
    return out


def default_gateway():
    try:
        with open("/proc/net/route") as fh:
            for line in fh.readlines()[1:]:
                p = line.split()
                if p[1] == "00000000" and int(p[3], 16) & 2:
                    return socket.inet_ntoa(struct.pack("<L", int(p[2], 16)))
    except (OSError, ValueError):
        pass
    return None


def ptr_lookup(ip, server, timeout=1.0):
    if not server or ":" in ip:
        return ""
    try:
        name = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
        r = DNSRecord.parse(DNSRecord.question(name, "PTR").send(server, 53, timeout=timeout))
        for rr in r.rr:
            return str(rr.rdata).rstrip(".")
    except Exception:
        pass
    return ""


def is_private_mac(mac):
    """Locally-administered bit set = randomized 'private Wi-Fi address' (iOS/Android/Windows)."""
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False


class NetworkTracker:
    """Every 15 s: refresh ARP into the policy, flush per-device counters, resolve new hostnames."""

    def __init__(self, engine, db):
        self.engine, self.db = engine, db
        self.gateway = default_gateway()
        self._named = set()

    def run(self, stop):
        while not stop.wait(15):
            try:
                self.tick()
            except Exception:
                log.exception("network tracker")

    def tick(self):
        arp = read_arp()
        self.engine.policy.arp = arp
        if any(self.engine.policy.known_macs.get(ip) != mac for ip, mac in arp.items()):
            self.engine.policy.known_macs.update(arp)
        devs, self.engine.devices = self.engine.devices, {}
        if devs:
            self.db.upsert_devices([(ip, arp.get(ip, ""), int(f), int(l), n) for ip, (f, l, n) in devs.items()])
        for row in self.db.rows("SELECT ip FROM devices WHERE hostname='' LIMIT 20"):
            ip = row["ip"]
            if ip in self._named:
                continue
            self._named.add(ip)
            name = ptr_lookup(ip, self.gateway)
            if name:
                self.db.execute("UPDATE devices SET hostname=? WHERE ip=?", (name, ip))


def _read(path, default=""):
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return default


def system_info(data_dir):
    mem = {}
    for line in _read("/proc/meminfo").splitlines():
        k, _, v = line.partition(":")
        mem[k] = int(v.split()[0]) * 1024 if v.split() else 0
    du = shutil.disk_usage(data_dir)
    temp = _read("/sys/class/thermal/thermal_zone0/temp")
    fans = glob.glob("/sys/devices/platform/cooling_fan/hwmon/*/fan1_input")
    load = os.getloadavg()
    dbsize = sum(os.path.getsize(p) for p in glob.glob(os.path.join(data_dir, "piehole.db*")))
    return {
        "hostname": socket.gethostname(),
        "model": _read("/proc/device-tree/model").replace("\x00", "") or platform.machine(),
        "os": _read("/etc/os-release").split("PRETTY_NAME=")[-1].split("\n")[0].strip('"') if os.path.exists("/etc/os-release") else platform.platform(),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "cpu_temp_c": round(int(temp) / 1000, 1) if temp.isdigit() else None,
        "fan_rpm": int(_read(fans[0], "0")) if fans else None,
        "load": [round(x, 2) for x in load],
        "mem_total": mem.get("MemTotal", 0), "mem_available": mem.get("MemAvailable", 0),
        "disk_total": du.total, "disk_used": du.used,
        "uptime_s": int(float(_read("/proc/uptime", "0 0").split()[0])),
        "db_size": dbsize,
        "gateway": default_gateway(),
        "boot_time": int(time.time() - float(_read("/proc/uptime", "0 0").split()[0])),
    }
