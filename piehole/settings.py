# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""Runtime settings editable from the admin console (stored in DB, applied over piehole.toml)."""
import json
import re

IP_RE = re.compile(r"^[0-9a-fA-F:.]+(#\d{1,5})?$")


def _upstreams(v):
    items = [x.strip() for x in (v if isinstance(v, list) else str(v).split(",")) if x.strip()]
    if not items or not all(IP_RE.match(x) for x in items):
        raise ValueError("upstreams must be IP addresses, optionally ip#port")
    return items


def _int(lo, hi):
    def f(v):
        v = int(v)
        if not lo <= v <= hi:
            raise ValueError(f"must be between {lo} and {hi}")
        return v
    return f


def _bool(v):
    return v in (True, 1, "1", "true", "on", "yes")


def _choice(*opts):
    def f(v):
        if v not in opts:
            raise ValueError(f"must be one of {opts}")
        return v
    return f


MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


def mac(v):
    v = str(v).strip().lower().replace("-", ":")
    if not MAC_RE.match(v):
        raise ValueError(f"invalid MAC address: {v!r} (format aa:bb:cc:dd:ee:ff)")
    return v


def _macs(v):
    items = [x for x in (v if isinstance(v, list) else str(v).split(",")) if str(x).strip()]
    return [mac(x) for x in items]


def _hhmm(v):
    if not re.match(r"^\d{2}:\d{2}$", str(v)):
        raise ValueError("format HH:MM")
    return v


# key: (section, attribute, validator)
EDITABLE = {
    "upstreams": ("dns", "upstreams", _upstreams),
    "block_mode": ("dns", "block_mode", _choice("null", "nxdomain")),
    "blocked_ttl": ("dns", "blocked_ttl", _int(0, 86400)),
    "upstream_timeout": ("dns", "upstream_timeout", lambda v: max(0.3, min(10.0, float(v)))),
    "learning_enabled": ("learning", "enabled", _bool),
    "auto_block_threshold": ("learning", "auto_block_threshold", _int(50, 99)),
    "suspect_threshold": ("learning", "suspect_threshold", _int(30, 99)),
    "strict_mode": ("learning", "strict_mode", _bool),
    "cname_inspection": ("learning", "cname_inspection", _bool),
    "max_learned_per_hour": ("learning", "max_learned_per_hour", _int(1, 10000)),
    "privacy_level": ("storage", "privacy_level", _int(0, 3)),
    "log_retention_days": ("storage", "log_retention_days", _int(1, 365)),
    "update_time": ("gravity", "update_time", _hhmm),
    "pause_minutes": ("hardware", "pause_minutes", _int(1, 240)),
    "fw_mode": ("firewall", "mode", _choice("dns", "bridge")),
    "fw_enforce_dns": ("firewall", "enforce_dns", _bool),
    "fw_block_doh": ("firewall", "block_doh", _bool),
    "fw_block_bypass": ("firewall", "block_bypass", _bool),
    "fw_exempt_macs": ("firewall", "exempt_macs", _macs),
    "fw_pi_ip": ("firewall", "pi_ip", lambda v: str(v).strip()),
}


def current(cfg):
    return {k: getattr(getattr(cfg, sec), attr, None) for k, (sec, attr, _) in EDITABLE.items()}


def apply(cfg, engine, db, values, persist=True):
    clean = {}
    for k, v in values.items():
        if k not in EDITABLE:
            continue
        sec, attr, fn = EDITABLE[k]
        try:
            clean[k] = fn(v)
        except (ValueError, TypeError) as e:
            raise ValueError(f"{k}: {e}")
    if clean.get("suspect_threshold", cfg.learning.suspect_threshold) > clean.get(
            "auto_block_threshold", cfg.learning.auto_block_threshold):
        raise ValueError("suspect threshold must be <= auto-block threshold")
    for k, v in clean.items():
        sec, attr, _ = EDITABLE[k]
        setattr(getattr(cfg, sec), attr, v)
    engine.learning = cfg.learning.enabled
    db.privacy = getattr(cfg.storage, "privacy_level", 0)
    if persist:
        saved = json.loads(db.get_meta("settings", "{}"))
        saved.update(clean)
        db.set_meta("settings", json.dumps(saved))
    with engine.lock:
        engine.verdicts.clear()
    return clean


def load_saved(cfg, engine, db):
    if not hasattr(cfg.storage, "privacy_level"):
        cfg.storage.privacy_level = 0
    try:
        apply(cfg, engine, db, json.loads(db.get_meta("settings", "{}")), persist=False)
    except ValueError:
        pass
