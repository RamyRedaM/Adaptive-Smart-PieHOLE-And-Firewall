# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""Decision engine shared by the DNS server, admin console and hardware."""
import logging
import os
import threading
import time
from collections import Counter, OrderedDict, deque

from . import blocklist
from .classifier import Classifier
from .policy import Policy
from .services import BYPASS_CANARIES

log = logging.getLogger("piehole.engine")

LEARNABLE_QTYPES = {"A", "AAAA", "HTTPS", "SVCB", "CNAME"}
LOCAL_SUFFIXES = (".arpa", ".local", ".lan", ".home", ".internal", ".localdomain", ".corp")
SMART_STATUSES = ("blocked-learned", "blocked-cname", "blocked-strict")


class Decision:
    __slots__ = ("block", "status", "reason", "score")

    def __init__(self, block, status, reason="", score=None):
        self.block, self.status, self.reason, self.score = block, status, reason, score


class Engine:
    def __init__(self, cfg, db):
        self.cfg, self.db = cfg, db
        self.data_dir = cfg.storage.data_dir
        self.lists_dir = os.path.join(self.data_dir, "lists")
        os.makedirs(self.lists_dir, exist_ok=True)
        self.benign_path = os.path.join(self.data_dir, "benign.txt")
        self.lists = {}             # adlist id -> frozenset(domains)
        self.custom = {}            # auto-learned: domain -> "learned" | "cname"
        self.local = {}             # local DNS: name -> [(type, value)]
        self.policy = Policy(db)
        self.classifier = Classifier(cfg, self.data_dir)
        self.learning = cfg.learning.enabled
        self.paused_until = 0.0
        self.stats = Counter()
        self.started = time.time()
        self.verdicts = OrderedDict()
        self.learn_times = deque()
        self.listeners = []
        self.lock = threading.RLock()
        self.busy = ""
        self.gravity_log = deque(maxlen=200)
        self.devices = {}           # ip -> [first, last, delta]

    # ---------- lifecycle ----------
    def load(self):
        self._seed_and_migrate()
        self.custom = {r["domain"]: r["source"] for r in self.db.blocks() if r["source"] in ("learned", "cname")}
        for a in self.db.rows("SELECT id FROM adlists WHERE enabled=1"):
            self.lists[a["id"]] = frozenset(blocklist.load_list(self._list_path(a["id"])))
        self.reload_local()
        self.classifier.load()
        log.info("loaded: gravity=%d (in %d lists) learned=%d", self.gravity_size, len(self.lists), len(self.custom))

    def _seed_and_migrate(self):
        db = self.db
        if not db.scalar("SELECT COUNT(*) FROM adlists"):
            for url in self.cfg.gravity.sources:
                db.execute("INSERT OR IGNORE INTO adlists(url, comment) VALUES (?, 'default')", (url,))
        # v1 -> v2: global allowlist and manual blocks become "everyone" rules
        for r in db.rows("SELECT * FROM allows"):
            db.execute("INSERT OR IGNORE INTO rules(domain,action,kind,comment) VALUES (?,?,?,?)",
                       (r["domain"], "allow", "exact", r["note"] or "migrated"))
        db.execute("DELETE FROM allows")
        for r in db.rows("SELECT * FROM blocks WHERE source='manual'"):
            db.execute("INSERT OR IGNORE INTO rules(domain,action,kind,comment) VALUES (?,?,?,?)",
                       (r["domain"], "deny", "exact", "migrated"))
        db.execute("DELETE FROM blocks WHERE source='manual'")
        self.policy.reload()

    def _list_path(self, lid):
        return os.path.join(self.lists_dir, f"{lid}.txt")

    def reload_local(self):
        local = {}
        for r in self.db.rows("SELECT * FROM local_dns"):
            local.setdefault(r["name"].lower(), []).append((r["type"], r["value"]))
        self.local = local

    def policy_changed(self):
        self.policy.reload()
        with self.lock:
            self.verdicts.clear()
        self.emit("list")

    def emit(self, event, domain=""):
        for fn in list(self.listeners):
            try:
                fn(event, domain)
            except Exception:
                pass

    @property
    def gravity_size(self):
        return sum(len(s) for s in self.lists.values())

    def gravity_union(self):
        u = set()
        for s in self.lists.values():
            u |= s
        return u

    # ---------- global state ----------
    @property
    def paused(self):
        return time.time() < self.paused_until

    def pause(self, seconds):
        """seconds > 0 timed pause, -1 indefinite, 0 resume."""
        if seconds < 0:
            self.paused_until = float("inf")
        else:
            self.paused_until = time.time() + seconds if seconds > 0 else 0
        self.emit("pause" if self.paused else "resume")

    def set_learning(self, on):
        self.learning = bool(on)
        self.cfg.learning.enabled = self.learning
        self.emit("learning", "on" if on else "off")

    # ---------- matching ----------
    @staticmethod
    def skip_name(domain):
        return "." not in domain or domain.endswith(LOCAL_SUFFIXES)

    def gravity_hit(self, domain, lists):
        for lid in lists:
            s = self.lists.get(lid)
            if s:
                hit = blocklist.suffix_match(domain, s)
                if hit:
                    return lid, hit
        return None, None

    def learned_hit(self, domain):
        hit = blocklist.suffix_match(domain, self.custom)
        return (self.custom[hit], hit) if hit else (None, None)

    def track(self, ip):
        now = time.time()
        d = self.devices.get(ip)
        if d:
            d[1] = now
            d[2] += 1
        else:
            self.devices[ip] = [now, now, 1]

    # ---------- the decision ----------
    def decide(self, domain, qtype, ip="127.0.0.1", dry=False):
        if self.skip_name(domain):
            return Decision(False, "local")
        # firewall layer: hard access control, applies even while ad blocking is paused
        mb = self.policy.mac_blocked(ip)
        if mb:
            return Decision(True, "blocked-mac", mb["name"] or mb["mac"])
        if domain in BYPASS_CANARIES and getattr(self.cfg.firewall, "block_bypass", True):
            return Decision(True, "blocked-bypass", "encrypted-DNS / private-relay canary")
        ctx = self.policy.ctx(ip)
        # per-device app firewall: blocks and curfews also survive ad-blocking pauses
        app = self.policy.app_hit(domain, ctx)
        if app and app[0] != "allowed-app":
            return Decision(True, app[0], app[1])
        if self.paused and not dry:
            return Decision(False, "paused")
        if self.policy.client_paused(ctx):
            return Decision(False, "client-paused", ctx.label)
        t = self.policy.match_rule("allow", domain, ctx)
        if t:
            return Decision(False, "allowed-rule", t[3])
        t = self.policy.match_rule("deny", domain, ctx)
        if t:
            return Decision(True, "blocked-rule", t[3])
        hit = self.policy.control_hit(domain, ctx, services=not app)
        if hit:
            return Decision(True, hit[0], hit[1])
        if app:  # explicitly allowed app: skip adlists/AI for its own domains
            return Decision(False, "allowed-app", app[1])
        if not ctx.groups:
            return Decision(False, "no-group")
        if ctx.use_gravity:
            lid, hit = self.gravity_hit(domain, ctx.lists)
            if lid:
                return Decision(True, "blocked-gravity", f"{hit} (list #{lid})")
        if ctx.use_learned:
            src, hit = self.learned_hit(domain)
            if src:
                return Decision(True, f"blocked-{src}", hit)
        if not self.learning or not ctx.use_learned or qtype not in LEARNABLE_QTYPES:
            return Decision(False, "allowed")

        score, reasons, protected = self.verdict(domain)
        why = " ".join(reasons)
        lc = self.cfg.learning
        if score >= lc.auto_block_threshold and not protected and (dry or self._learn_budget()):
            if not dry:
                self.learn(domain, "learned", score, why)
            return Decision(True, "blocked-learned", why, score)
        if score >= lc.suspect_threshold:
            if not dry:
                self.db.upsert_suspect(domain, score, why)
            if lc.strict_mode and not protected:
                return Decision(True, "blocked-strict", why, score)
            return Decision(False, "suspect", why, score)
        return Decision(False, "allowed", "", score)

    def verdict(self, domain):
        with self.lock:
            v = self.verdicts.get(domain)
            if v:
                self.verdicts.move_to_end(domain)
                return v
        v = self.classifier.score(domain)
        with self.lock:
            self.verdicts[domain] = v
            if len(self.verdicts) > 50000:
                self.verdicts.popitem(last=False)
        return v

    def _learn_budget(self):
        now = time.time()
        while self.learn_times and now - self.learn_times[0] > 3600:
            self.learn_times.popleft()
        if len(self.learn_times) >= self.cfg.learning.max_learned_per_hour:
            return False
        self.learn_times.append(now)
        return True

    def cname_hit(self, qname, targets, ip="127.0.0.1"):
        if not self.cfg.learning.cname_inspection:
            return None
        ctx = self.policy.ctx(ip)
        if self.policy.match_rule("allow", qname, ctx):
            return None
        for t in targets:
            if self.policy.match_rule("allow", t, ctx):
                continue
            lid, hit = self.gravity_hit(t, ctx.lists if ctx.use_gravity else ())
            if not lid and ctx.use_learned:
                _src, hit = self.learned_hit(t)
            if hit:
                self.learn(qname, "cname", 100, f"cname->{t} ({hit})")
                return t
        return None

    # ---------- AI list management ----------
    def learn(self, domain, source, score, reason):
        with self.lock:
            self.custom[domain] = source
        self.db.add_block(domain, source, score, reason)
        self.stats["learned"] += 1
        log.info("LEARNED %s score=%s %s", domain, score, reason)
        self.emit("learned", domain)

    def reject_learned(self, domain):
        """AI false positive: drop it, allow it for everyone, teach the model."""
        with self.lock:
            self.custom.pop(domain, None)
        self.db.remove_block(domain)
        self.add_rule(domain, "allow", "exact", comment="AI false positive")
        self.db.add_feedback(domain, 0)
        self.classifier.feedback(domain, False)

    def unlearn(self, domain):
        with self.lock:
            self.custom.pop(domain, None)
        self.db.remove_block(domain)
        self.policy_changed()

    def confirm_suspect(self, domain):
        self.add_rule(domain, "deny", "exact", comment="AI suspect confirmed")
        self.db.remove_suspect(domain)
        self.db.add_feedback(domain, 1)
        self.classifier.feedback(domain, True)

    def dismiss_suspect(self, domain):
        self.db.remove_suspect(domain)
        self.db.add_feedback(domain, 0)
        self.classifier.feedback(domain, False)
        with self.lock:
            self.verdicts.pop(domain, None)

    def add_rule(self, domain, action, kind="exact", groups=(), client_id=0, comment=""):
        domain = domain.strip() if kind == "regex" else domain.strip().lower().rstrip(".")
        db = self.db
        db.execute("INSERT OR IGNORE INTO rules(domain,action,kind,client_id,comment) VALUES (?,?,?,?,?)",
                   (domain, action, kind, int(client_id or 0), comment))
        rid = db.scalar("SELECT id FROM rules WHERE domain=? AND action=? AND kind=? AND client_id=?",
                        (domain, action, kind, int(client_id or 0)))
        db.execute("UPDATE rules SET enabled=1 WHERE id=?", (rid,))
        for g in groups or ():
            db.execute("INSERT OR IGNORE INTO rule_groups VALUES (?,?)", (rid, int(g)))
        if action == "deny" and kind == "exact" and not client_id and not groups:
            db.add_feedback(domain, 1)
            self.classifier.feedback(domain, True)
        self.policy_changed()
        return rid

    # ---------- maintenance ----------
    def update_gravity(self):
        self.busy = "updating adlists"
        self.gravity_log.clear()
        self._glog("Gravity update started")
        try:
            rows = self.db.rows("SELECT * FROM adlists")
            new = {}
            for a in rows:
                if not a["enabled"]:
                    continue
                try:
                    doms = blocklist.parse_text(blocklist.fetch(a["url"]).decode("utf-8", "replace"))
                    blocklist.save_list(self._list_path(a["id"]), doms)
                    new[a["id"]] = frozenset(doms)
                    self.db.execute("UPDATE adlists SET count=?, status='ok', updated=? WHERE id=?",
                                    (len(doms), int(time.time()), a["id"]))
                    self._glog(f"[ok]   #{a['id']} {a['url']}  {len(doms):,} domains")
                except Exception as e:
                    cached = blocklist.load_list(self._list_path(a["id"]))
                    new[a["id"]] = frozenset(cached)
                    self.db.execute("UPDATE adlists SET status=? WHERE id=?",
                                    (f"error: {str(e)[:80]}" + (" (using cache)" if cached else ""), a["id"]))
                    self._glog(f"[fail] #{a['id']} {a['url']}  {e}")
            for f in os.listdir(self.lists_dir):
                if f.endswith(".txt") and int(f[:-4]) not in {a["id"] for a in rows}:
                    os.remove(os.path.join(self.lists_dir, f))
            self.lists = new
            self.db.set_meta("gravity_updated", int(time.time()))
            self._glog(f"Done: {self.gravity_size:,} domains in {len(new)} lists "
                       f"({len(self.gravity_union()):,} unique)")
            self.policy_changed()
        finally:
            self.busy = ""

    def _glog(self, msg):
        self.gravity_log.append(time.strftime("%H:%M:%S ") + msg)
        log.info(msg)

    def retrain(self):
        self.busy = "training AI model"
        self._glog("Training AI model...")
        try:
            gravity = self.gravity_union()
            benign = blocklist.load_list(self.benign_path)
            try:
                fresh = blocklist.download_benign(self.cfg.learning.benign_source, self.cfg.learning.benign_count)
                if fresh:
                    benign = fresh
                    blocklist.save_list(self.benign_path, fresh)
            except Exception as e:
                self._glog(f"benign list download failed ({e}), using cached copy")
            benign = [d for d in benign if d not in gravity]
            allows = [r["domain"] for r in self.db.rows(
                "SELECT domain FROM rules WHERE action='allow' AND kind='exact' AND client_id=0")]
            self.classifier.train(gravity, benign, self.db.feedback(), allows)
            with self.lock:
                self.verdicts.clear()
            self.db.set_meta("model_trained", int(time.time()))
            self._glog(f"AI model trained on {len(gravity):,} ad and {len(benign):,} normal domains")
        finally:
            self.busy = ""
