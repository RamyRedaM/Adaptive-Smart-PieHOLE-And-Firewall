# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""Configuration loading with safe defaults."""
import tomllib
from types import SimpleNamespace

DEFAULTS = {
    "dns": {
        "listen_address": "0.0.0.0", "listen_port": 53,
        "upstreams": ["1.1.1.1", "9.9.9.9"], "upstream_timeout": 2.0,
        "block_mode": "null", "blocked_ttl": 60, "cache_size": 20000, "max_cache_ttl": 3600,
    },
    "gravity": {"sources": [], "update_time": "03:30"},
    "learning": {
        "enabled": True, "auto_block_threshold": 85, "suspect_threshold": 60,
        "strict_mode": False, "cname_inspection": True, "max_learned_per_hour": 200,
        "protect_top_n": 10000, "benign_source": "https://tranco-list.eu/top-1m.csv.zip",
        "benign_count": 100000, "extra_protected": [],
    },
    "web": {"host": "0.0.0.0", "port": 8080, "username": "admin", "password": "change-me"},
    "hardware": {
        "enabled": True, "led_ok": 17, "led_block": 27, "led_learn": 22, "button": 23,
        "oled": True, "oled_i2c_address": 0x3C, "pause_minutes": 5,
    },
    "firewall": {
        "mode": "dns", "bridge": "br0", "pi_ip": "", "enforce_dns": True, "block_doh": True,
        "block_bypass": True, "exempt_macs": [],
    },
    "storage": {"data_dir": "/var/lib/smart-piehole", "log_retention_days": 14, "privacy_level": 0},
}


def _ns(d):
    return SimpleNamespace(**{k: _ns(v) if isinstance(v, dict) else v for k, v in d.items()})


def load(path=None, overrides=None):
    merged = {k: dict(v) for k, v in DEFAULTS.items()}
    if path:
        with open(path, "rb") as fh:
            user = tomllib.load(fh)
        for section, values in user.items():
            merged.setdefault(section, {}).update(values)
    for section, values in (overrides or {}).items():
        merged.setdefault(section, {}).update(values)
    return _ns(merged)
