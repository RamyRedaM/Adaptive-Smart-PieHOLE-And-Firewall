# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""Per-group / per-device policy: allow & deny rules, adlist assignment, service blocking, schedules.

Evaluation order for a query from device D (first match wins):
  0. firewall layer (ignores pauses): MAC block        -> block   (blocked-mac)
     bypass canary (Firefox DoH / iCloud Relay)        -> NXDOMAIN (blocked-bypass)
     app firewall: app set to Block, or Curfew in window-> block   (blocked-app / blocked-curfew)
  1. device blocking disabled or device paused          -> allow   (client-paused)
  2. allow rules  (exact > wildcard > regex) for D       -> allow   (allowed-rule)
  3. deny rules   (exact > wildcard > regex) for D       -> block   (blocked-rule)
  4. active controls: service block / block-all schedule -> block   (blocked-service / blocked-schedule)
     (an app set to Allow for D skips service blocks, but not "block all internet")
  5. D's groups all disabled                             -> allow   (no-group)
  6. adlists assigned to D's groups (gravity)            -> block   (blocked-gravity)
  7. auto-learned list (if a group uses it)              -> block   (blocked-learned / blocked-cname)
  8. AI classifier                                       -> block / suspect / allow
Targets: a rule/adlist with no groups and no device applies to everyone.
"""
import json
import re
import threading
import time
from collections import defaultdict

from .blocklist import suffix_match
from .services import SERVICE_SETS, app_of

DEFAULT_CURFEW = {"scheduled": 1, "start": "22:00", "end": "06:00", "days": "0123456", "enabled": 1}


def hm(s):
    h, _, m = str(s).partition(":")
    return int(h) * 60 + int(m or 0)


def schedule_active(c, now=None):
    if not c["scheduled"]:
        return True
    t = time.localtime(now)
    wday, minute = t.tm_wday, t.tm_hour * 60 + t.tm_min
    s, e, days = hm(c["start"]), hm(c["end"]), c["days"]
    if s <= e:
        return str(wday) in days and s <= minute < e
    return (str(wday) in days and minute >= s) or (str((wday - 1) % 7) in days and minute < e)


class Ctx:
    __slots__ = ("ip", "client", "groups", "use_gravity", "use_learned", "lists")

    def __init__(self, ip, client, groups, use_gravity, use_learned, lists):
        self.ip, self.client, self.groups = ip, client, groups
        self.use_gravity, self.use_learned, self.lists = use_gravity, use_learned, lists

    @property
    def label(self):
        return (self.client or {}).get("name") or self.ip


class Policy:
    def __init__(self, db):
        self.db = db
        self.lock = threading.RLock()
        self.arp = {}                 # ip -> mac (live ARP, refreshed by the network tracker)
        self.known_macs = {}          # ip -> last MAC seen (fallback when the ARP entry has expired)
        self._ctx_cache = {}
        self.reload()

    # ---------- load ----------
    def reload(self):
        db = self.db
        groups = {g["id"]: g for g in db.rows("SELECT * FROM groups")}
        cg = defaultdict(set)
        for r in db.rows("SELECT * FROM client_groups"):
            cg[r["client_id"]].add(r["group_id"])
        by_ident, by_id = {}, {}
        for c in db.rows("SELECT * FROM clients"):
            c["groups"] = cg.get(c["id"], set())
            by_ident[c["ident"].lower()] = c
            by_id[c["id"]] = c

        rg = defaultdict(set)
        for r in db.rows("SELECT * FROM rule_groups"):
            rg[r["rule_id"]].add(r["group_id"])
        rules = {a: {"exact": defaultdict(list), "wildcard": defaultdict(list), "regex": []}
                 for a in ("allow", "deny")}
        for r in db.rows("SELECT * FROM rules WHERE enabled=1"):
            tgt = (frozenset(rg.get(r["id"], ())), r["client_id"] or 0, r["id"], r["domain"])
            bucket = rules.get(r["action"])
            if bucket is None:
                continue
            if r["kind"] == "regex":
                try:
                    bucket["regex"].append((re.compile(r["domain"], re.I), tgt))
                except re.error:
                    continue
            else:
                bucket[r["kind"]][r["domain"]].append(tgt)

        ag = defaultdict(set)
        for r in db.rows("SELECT * FROM adlist_groups"):
            ag[r["adlist_id"]].add(r["group_id"])
        adlists = {a["id"]: frozenset(ag.get(a["id"], ())) for a in db.rows("SELECT * FROM adlists WHERE enabled=1")}

        controls = []
        for c in db.rows("SELECT * FROM controls WHERE enabled=1"):
            try:
                c["services"] = [s for s in json.loads(c["services"] or "[]") if s in SERVICE_SETS]
            except ValueError:
                c["services"] = []
            controls.append(c)

        known = {r["ip"]: r["mac"] for r in db.rows("SELECT ip, mac FROM devices WHERE mac!=''")}
        mac_blocks = db.rows("SELECT * FROM mac_blocks WHERE enabled=1")
        app_rules = defaultdict(dict)
        for r in db.rows("SELECT * FROM app_rules"):
            app_rules[r["client_id"]][r["app"]] = r["mode"]
        curfews = {}
        for r in db.rows("SELECT * FROM curfews WHERE enabled=1"):
            r["scheduled"] = 1
            curfews[r["client_id"]] = r
        with self.lock:
            self.known_macs = known
            self.mac_blocks, self.app_rules, self.curfews = mac_blocks, dict(app_rules), curfews
            self.groups, self.by_ident, self.by_id = groups, by_ident, by_id
            self.rules, self.adlists, self.controls = rules, adlists, controls
            self._ctx_cache = {}

    # ---------- device context ----------
    def find_client(self, ip):
        mac = self.arp.get(ip) or self.known_macs.get(ip, "")
        return (mac and self.by_ident.get(mac.lower())) or self.by_ident.get(ip)

    def ctx(self, ip):
        client = self.find_client(ip)
        raw = client["groups"] if client and client["groups"] else {0}
        key = (frozenset(raw), id(self.groups))
        with self.lock:
            cached = self._ctx_cache.get(key)
        if cached is None:
            groups = frozenset(g for g in raw if self.groups.get(g, {}).get("enabled", 0))
            use_g = any(self.groups[g]["use_gravity"] for g in groups)
            use_l = any(self.groups[g]["use_learned"] for g in groups)
            lists = frozenset(lid for lid, gs in self.adlists.items() if not gs or gs & groups) if use_g else frozenset()
            cached = (groups, use_g, use_l, lists)
            with self.lock:
                self._ctx_cache[key] = cached
        return Ctx(ip, client, *cached)

    @staticmethod
    def _applies(tgt, ctx):
        groups, client_id = tgt[0], tgt[1]
        if client_id:
            return bool(ctx.client) and ctx.client["id"] == client_id
        return not groups or bool(groups & ctx.groups)

    # ---------- rule matching ----------
    def match_rule(self, action, domain, ctx):
        r = self.rules[action]
        for t in r["exact"].get(domain, ()):
            if self._applies(t, ctx):
                return t
        if r["wildcard"]:
            cand = domain
            while True:
                for t in r["wildcard"].get(cand, ()):
                    if self._applies(t, ctx):
                        return t
                i = cand.find(".")
                if i == -1:
                    break
                cand = cand[i + 1:]
        for rx, t in r["regex"]:
            if rx.search(domain) and self._applies(t, ctx):
                return t
        return None

    def control_hit(self, domain, ctx, now=None, services=True):
        for c in self.controls:
            tt = c["target_type"]
            if tt == "group" and c["target_id"] not in ctx.groups:
                continue
            if tt == "client" and not (ctx.client and ctx.client["id"] == c["target_id"]):
                continue
            if not schedule_active(c, now):
                continue
            if c["block_all"]:
                return "blocked-schedule", c["name"]
            for svc in (c["services"] if services else ()):
                if suffix_match(domain, SERVICE_SETS[svc]):
                    return "blocked-service", f"{c['name']}: {svc}"
        return None

    # ---------- MAC blocking ----------
    def mac_of(self, ip):
        return (self.arp.get(ip) or self.known_macs.get(ip, "")).lower()

    def active_mac_blocks(self, now=None):
        return {b["mac"]: b for b in self.mac_blocks if schedule_active(b, now)}

    def mac_blocked(self, ip, now=None):
        mac = self.mac_of(ip)
        if not mac:
            return None
        for b in self.mac_blocks:
            if b["mac"] == mac and schedule_active(b, now):
                return b
        return None

    # ---------- app firewall ----------
    def curfew_for(self, client_id):
        return self.curfews.get(client_id) or self.curfews.get(0) or DEFAULT_CURFEW

    def app_mode(self, app, ctx):
        cid = ctx.client["id"] if ctx.client else None
        if cid is not None:
            mode = self.app_rules.get(cid, {}).get(app)
            if mode:
                return mode, cid
        return self.app_rules.get(0, {}).get(app), 0

    def app_hit(self, domain, ctx, now=None):
        """Returns (status, reason) or None. status in allowed-app / blocked-app / blocked-curfew."""
        if not self.app_rules:
            return None
        app = app_of(domain)
        if not app:
            return None
        mode, cid = self.app_mode(app, ctx)
        if mode == "allow":
            return "allowed-app", app
        if mode == "block":
            return "blocked-app", app
        if mode == "curfew":
            cf = self.curfew_for(ctx.client["id"] if ctx.client else 0)
            if schedule_active(cf, now):
                return "blocked-curfew", f"{app} (curfew {cf['start']}-{cf['end']})"
        return None

    def client_paused(self, ctx):
        c = ctx.client
        return bool(c) and (not c["blocking"] or c["paused_until"] > time.time())
