# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""Smart PieHOLE admin console: REST API + single-page web app."""
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import timedelta

from flask import Flask, Response, jsonify, request, send_from_directory, session
from werkzeug.security import check_password_hash, generate_password_hash

from . import __version__, settings
from .blocklist import suffix_match
from .netinfo import is_private_mac, system_info
from .services import CATEGORY_LABELS, SERVICES, catalog

log = logging.getLogger("piehole.web")
STATIC = os.path.join(os.path.dirname(__file__), "static")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9_*]([a-z0-9_.-]*[a-z0-9_])?$")
STATUS_GROUPS = {
    "blocked": "status LIKE 'blocked%'",
    "allowed": "status NOT LIKE 'blocked%'",
    "smart": "status IN ('blocked-learned','blocked-cname','blocked-strict')",
    "policy": "status IN ('blocked-rule','blocked-service','blocked-schedule','blocked-app','blocked-curfew','blocked-mac','blocked-bypass')",
    "firewall": "status IN ('blocked-app','blocked-curfew','blocked-mac','blocked-bypass')",
    "gravity": "status='blocked-gravity'",
    "suspect": "status='suspect'",
}


class ApiError(Exception):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.code = code


def create_app(cfg, engine, db, frontend=None, firewall=None):
    app = Flask("smart-piehole", static_folder=None)
    key_path = os.path.join(cfg.storage.data_dir, "secret.key")
    if not os.path.exists(key_path):
        with open(key_path, "w") as fh:
            fh.write(secrets.token_hex(32))
        os.chmod(key_path, 0o600)
    app.secret_key = open(key_path).read().strip()
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                      PERMANENT_SESSION_LIFETIME=timedelta(hours=12))
    attempts = defaultdict(deque)
    resolver = frontend.resolver if frontend else None
    pol = engine.policy

    # ------------------------------------------------------------------ auth
    def password_ok(pw):
        h = db.get_meta("password_hash")
        if h:
            return check_password_hash(h, pw or "")
        return hmac.compare_digest(pw or "", cfg.web.password)

    def basic_ok():
        a = request.authorization
        return bool(a) and hmac.compare_digest(a.username or "", cfg.web.username) and password_ok(a.password)

    def user():
        return session.get("user") or (cfg.web.username if basic_ok() else None)

    @app.before_request
    def guard():
        p = request.path
        if not p.startswith("/api/") or p.startswith("/api/auth/"):
            return None
        if session.get("user"):
            if request.method != "GET" and request.headers.get("X-Requested-With") != "SmartPieHOLE":
                return jsonify(error="missing CSRF header"), 403
            return None
        if basic_ok():
            return None
        return jsonify(error="login required"), 401

    @app.errorhandler(ApiError)
    def api_error(e):
        return jsonify(error=str(e)), e.code

    @app.errorhandler(ValueError)
    def value_error(e):
        return jsonify(error=str(e)), 400

    def body():
        return request.get_json(silent=True) or {}

    def audit(action, detail=""):
        db.audit(user() or "?", request.remote_addr, action, detail)

    def hours():
        return max(1, min(24 * 365, int(request.args.get("hours", 24))))

    def since():
        return int(time.time()) - hours() * 3600

    def clean_domain(d, kind="exact"):
        d = (d or "").strip()
        if kind == "regex":
            try:
                re.compile(d)
            except re.error as e:
                raise ApiError(f"invalid regex: {e}")
            if not d:
                raise ApiError("empty regex")
            return d
        d = d.lower().rstrip(".")
        if d.startswith("*."):
            d = d[2:]
        if not DOMAIN_RE.match(d):
            raise ApiError("invalid domain")
        return d

    @app.post("/api/auth/login")
    def login():
        ip = request.remote_addr
        q = attempts[ip]
        while q and time.time() - q[0] > 60:
            q.popleft()
        if len(q) >= 5:
            return jsonify(error="too many attempts, wait a minute"), 429
        b = body()
        if hmac.compare_digest(b.get("username", cfg.web.username), cfg.web.username) and password_ok(b.get("password")):
            session.permanent = True
            session["user"] = cfg.web.username
            db.audit(cfg.web.username, ip, "login", "ok")
            return jsonify(ok=True, user=cfg.web.username)
        q.append(time.time())
        db.audit(b.get("username", "?"), ip, "login", "FAILED")
        return jsonify(error="wrong username or password"), 401

    @app.post("/api/auth/logout")
    def logout():
        session.clear()
        return jsonify(ok=True)

    @app.get("/api/auth/status")
    def auth_status():
        return jsonify(user=user(), version=__version__)

    # ------------------------------------------------------------------ static SPA
    @app.get("/")
    def index():
        return send_from_directory(STATIC, "index.html")

    @app.get("/static/<path:name>")
    def static_files(name):
        return send_from_directory(STATIC, name)

    @app.get("/api/status")
    def status():
        left = engine.paused_until - time.time()
        temp = None
        try:
            with open("/sys/class/thermal/thermal_zone0/temp") as fh:
                temp = round(int(fh.read()) / 1000, 1)
        except (OSError, ValueError):
            pass
        return jsonify(paused=engine.paused, paused_left_s=-1 if left == float("inf") else max(0, int(left)),
                       learning=engine.learning, busy=engine.busy, version=__version__, cpu_temp_c=temp,
                       suspects=db.scalar("SELECT COUNT(*) FROM suspects") or 0)

    # ------------------------------------------------------------------ global controls
    @app.post("/api/blocking")
    def blocking():
        secs = int(body().get("seconds", 0))
        engine.pause(secs)
        audit("blocking", "resume" if secs == 0 else f"pause {secs}s")
        return jsonify(ok=True, paused=engine.paused)

    @app.post("/api/learning")
    def learning():
        on = bool(body().get("enabled", not engine.learning))
        settings.apply(cfg, engine, db, {"learning_enabled": on})
        audit("learning", on)
        return jsonify(ok=True, learning=engine.learning)

    # ------------------------------------------------------------------ statistics
    @app.get("/api/stats/summary")
    def summary():
        s = since()
        r = db.one(f"SELECT COUNT(*) total, SUM({STATUS_GROUPS['blocked']}) blocked, "
                   f"SUM({STATUS_GROUPS['smart']}) smart, SUM({STATUS_GROUPS['policy']}) policy, "
                   "SUM(cached) cached, COUNT(DISTINCT domain) domains, COUNT(DISTINCT client) clients "
                   "FROM queries WHERE ts>=?", (s,))
        total = r["total"] or 0
        left = engine.paused_until - time.time()
        return jsonify({
            "queries": total, "blocked": r["blocked"] or 0, "blocked_smart": r["smart"] or 0,
            "blocked_policy": r["policy"] or 0, "cached": r["cached"] or 0,
            "percent_blocked": round(100 * (r["blocked"] or 0) / total, 1) if total else 0.0,
            "cache_rate": round(100 * (r["cached"] or 0) / total, 1) if total else 0.0,
            "unique_domains": r["domains"] or 0, "active_clients": r["clients"] or 0,
            "total_clients": db.scalar("SELECT COUNT(*) FROM devices") or 0,
            "gravity": engine.gravity_size, "adlists": len(engine.lists),
            "learned_total": len(engine.custom),
            "learned_period": db.scalar("SELECT COUNT(*) FROM blocks WHERE added_at>=?", (s,)) or 0,
            "suspects": db.scalar("SELECT COUNT(*) FROM suspects") or 0,
            "rules": db.scalar("SELECT COUNT(*) FROM rules WHERE enabled=1") or 0,
            "controls": db.scalar("SELECT COUNT(*) FROM controls WHERE enabled=1") or 0,
            "paused": engine.paused, "paused_left_s": -1 if left == float("inf") else max(0, int(left)),
            "learning": engine.learning, "busy": engine.busy, "model_trained": engine.classifier.trained,
            "uptime_s": int(time.time() - engine.started), "version": __version__,
        })

    def bucket():
        h = hours()
        return 60 if h <= 1 else 600 if h <= 24 else 3600 if h <= 168 else 3 * 3600

    @app.get("/api/stats/history")
    def history():
        b = bucket()
        rows = db.rows(f"SELECT (ts/{b})*{b} t, SUM({STATUS_GROUPS['allowed']}) allowed, "
                       f"SUM({STATUS_GROUPS['gravity']}) gravity, SUM({STATUS_GROUPS['smart']}) smart, "
                       f"SUM({STATUS_GROUPS['policy']}) policy, SUM(cached) cached "
                       "FROM queries WHERE ts>=? GROUP BY t ORDER BY t", (since(),))
        return jsonify(bucket=b, rows=rows)

    @app.get("/api/stats/clients_history")
    def clients_history():
        b, s = bucket(), since()
        top = [r["client"] for r in db.rows("SELECT client, COUNT(*) c FROM queries WHERE ts>=? "
                                            "GROUP BY client ORDER BY c DESC LIMIT 8", (s,))]
        series = {}
        if top:
            ph = ",".join("?" * len(top))
            for r in db.rows(f"SELECT client, (ts/{b})*{b} t, COUNT(*) c FROM queries WHERE ts>=? AND client IN ({ph}) "
                             "GROUP BY client, t ORDER BY t", (s, *top)):
                series.setdefault(r["client"], []).append([r["t"], r["c"]])
        return jsonify(bucket=b, labels=label_map(top), series=series)

    def label_map(ips):
        names = {}
        for ip in ips:
            c = pol.find_client(ip)
            dev = db.one("SELECT hostname FROM devices WHERE ip=?", (ip,))
            names[ip] = (c and c["name"]) or (dev and dev["hostname"]) or ip
        return names

    @app.get("/api/stats/breakdown")
    def breakdown():
        s = since()
        return jsonify(
            types=db.rows("SELECT qtype k, COUNT(*) c FROM queries WHERE ts>=? GROUP BY qtype ORDER BY c DESC", (s,)),
            upstreams=db.rows("SELECT upstream k, COUNT(*) c, ROUND(AVG(ms),1) ms FROM queries WHERE ts>=? "
                              "GROUP BY upstream ORDER BY c DESC", (s,)),
            statuses=db.rows("SELECT status k, COUNT(*) c FROM queries WHERE ts>=? GROUP BY status ORDER BY c DESC", (s,)),
        )

    @app.get("/api/stats/top")
    def top():
        s, n = since(), int(request.args.get("limit", 10))
        cl = db.rows("SELECT client k, COUNT(*) c FROM queries WHERE ts>=? GROUP BY client ORDER BY c DESC LIMIT ?", (s, n))
        cb = db.rows(f"SELECT client k, COUNT(*) c FROM queries WHERE ts>=? AND {STATUS_GROUPS['blocked']} "
                     "GROUP BY client ORDER BY c DESC LIMIT ?", (s, n))
        names = label_map({r["k"] for r in cl + cb})
        for r in cl + cb:
            r["name"] = names.get(r["k"], r["k"])
        return jsonify(
            permitted=db.rows(f"SELECT domain k, COUNT(*) c FROM queries WHERE ts>=? AND {STATUS_GROUPS['allowed']} "
                              "AND domain!='hidden' GROUP BY domain ORDER BY c DESC LIMIT ?", (s, n)),
            blocked=db.rows(f"SELECT domain k, COUNT(*) c, MAX(status) status FROM queries WHERE ts>=? AND "
                            f"{STATUS_GROUPS['blocked']} AND domain!='hidden' GROUP BY domain ORDER BY c DESC LIMIT ?", (s, n)),
            clients=cl, clients_blocked=cb)

    @app.get("/api/stats/learning")
    def learning_stats():
        days = int(request.args.get("days", 30))
        s = int(time.time()) - days * 86400
        return jsonify(
            learned=db.rows("SELECT date(added_at,'unixepoch','localtime') d, source, COUNT(*) c FROM blocks "
                            "WHERE added_at>=? GROUP BY d, source ORDER BY d", (s,)),
            suspects=db.rows("SELECT date(first_seen,'unixepoch','localtime') d, COUNT(*) c FROM suspects "
                             "WHERE first_seen>=? GROUP BY d ORDER BY d", (s,)))

    @app.get("/api/stats/device/<ip>")
    def device_stats(ip):
        s, b = since(), bucket()
        dev = db.one("SELECT * FROM devices WHERE ip=?", (ip,)) or {"ip": ip}
        c = pol.find_client(ip)
        r = db.one(f"SELECT COUNT(*) total, SUM({STATUS_GROUPS['blocked']}) blocked, COUNT(DISTINCT domain) domains "
                   "FROM queries WHERE ts>=? AND client=?", (s, ip))
        return jsonify(
            device=dev, client=client_json(c) if c else None, totals=r,
            history=db.rows(f"SELECT (ts/{b})*{b} t, SUM({STATUS_GROUPS['allowed']}) allowed, "
                            f"SUM({STATUS_GROUPS['blocked']}) blocked FROM queries WHERE ts>=? AND client=? "
                            "GROUP BY t ORDER BY t", (s, ip)),
            top_permitted=db.rows(f"SELECT domain k, COUNT(*) c FROM queries WHERE ts>=? AND client=? AND "
                                  f"{STATUS_GROUPS['allowed']} GROUP BY domain ORDER BY c DESC LIMIT 15", (s, ip)),
            top_blocked=db.rows(f"SELECT domain k, COUNT(*) c, MAX(status) status FROM queries WHERE ts>=? AND client=? "
                                f"AND {STATUS_GROUPS['blocked']} GROUP BY domain ORDER BY c DESC LIMIT 15", (s, ip)),
            rules=db.rows("SELECT * FROM rules WHERE client_id=?", (c["id"],)) if c else [],
            controls=db.rows("SELECT * FROM controls WHERE target_type='client' AND target_id=?", (c["id"],)) if c else [])

    # ------------------------------------------------------------------ query log
    @app.get("/api/queries")
    def queries():
        a = request.args
        where, args = ["ts>=?"], [since()]
        if a.get("after"):
            where.append("rowid>?")
            args.append(int(a["after"]))
        if a.get("client"):
            where.append("client=?")
            args.append(a["client"])
        if a.get("domain"):
            where.append("domain LIKE ?")
            args.append("%" + a["domain"].strip().lower() + "%")
        if a.get("qtype"):
            where.append("qtype=?")
            args.append(a["qtype"])
        st = a.get("status")
        if st in STATUS_GROUPS:
            where.append(STATUS_GROUPS[st])
        elif st:
            where.append("status=?")
            args.append(st)
        w = " AND ".join(where)
        limit, offset = min(1000, int(a.get("limit", 100))), int(a.get("offset", 0))
        rows = db.rows(f"SELECT rowid id, * FROM queries WHERE {w} ORDER BY rowid DESC LIMIT ? OFFSET ?",
                       (*args, limit, offset))
        names = label_map({r["client"] for r in rows})
        for r in rows:
            r["client_name"] = names.get(r["client"], r["client"])
        total = db.scalar(f"SELECT COUNT(*) FROM queries WHERE {w}", args) if not a.get("after") else None
        return jsonify(rows=rows, total=total)

    # ------------------------------------------------------------------ AI
    @app.get("/api/ai/status")
    def ai_status():
        c = engine.classifier
        return jsonify(trained=c.trained, vocab=c.nb.vocab, protected=len(c.protected),
                       trained_at=int(db.get_meta("model_trained", 0) or 0), learning=engine.learning,
                       busy=engine.busy, learned=len(engine.custom),
                       feedback=db.scalar("SELECT COUNT(*) FROM feedback"),
                       settings={k: v for k, v in settings.current(cfg).items()
                                 if k in ("auto_block_threshold", "suspect_threshold", "strict_mode",
                                          "cname_inspection", "max_learned_per_hour", "learning_enabled")})

    @app.get("/api/ai/learned")
    def ai_learned():
        return jsonify(db.rows("SELECT * FROM blocks ORDER BY added_at DESC LIMIT 2000"))

    @app.get("/api/ai/suspects")
    def ai_suspects():
        return jsonify(db.suspects())

    @app.get("/api/ai/score")
    def ai_score():
        d = clean_domain(request.args.get("domain"))
        score, reasons, protected = engine.classifier.score(d)
        return jsonify(domain=d, score=score, reasons=reasons, protected=protected,
                       auto=cfg.learning.auto_block_threshold, suspect=cfg.learning.suspect_threshold)

    @app.post("/api/ai/<action>")
    def ai_action(action):
        if action == "retrain":
            if engine.busy:
                raise ApiError("busy: " + engine.busy, 409)
            threading.Thread(target=engine.retrain, daemon=True).start()
            audit("ai.retrain")
            return jsonify(ok=True)
        d = clean_domain(body().get("domain"))
        fn = {"reject": engine.reject_learned, "unlearn": engine.unlearn,
              "confirm": engine.confirm_suspect, "dismiss": engine.dismiss_suspect}.get(action)
        if not fn:
            raise ApiError("unknown action", 404)
        fn(d)
        audit("ai." + action, d)
        return jsonify(ok=True)

    # ------------------------------------------------------------------ rules (allow / deny)
    def rule_json(r, rg):
        r["groups"] = sorted(rg.get(r["id"], []))
        return r

    @app.get("/api/rules")
    def rules_list():
        rg = defaultdict(list)
        for x in db.rows("SELECT * FROM rule_groups"):
            rg[x["rule_id"]].append(x["group_id"])
        return jsonify([rule_json(r, rg) for r in db.rows("SELECT * FROM rules ORDER BY created DESC")])

    @app.post("/api/rules")
    def rules_add():
        b = body()
        action, kind = b.get("action", "deny"), b.get("kind", "exact")
        if action not in ("allow", "deny") or kind not in ("exact", "wildcard", "regex"):
            raise ApiError("bad action/kind")
        d = clean_domain(b.get("domain"), kind)
        cid = int(b.get("client_id") or 0)
        if cid and cid not in pol.by_id:
            raise ApiError("unknown client")
        rid = engine.add_rule(d, action, kind, [int(g) for g in b.get("groups") or []], cid, b.get("comment", ""))
        if resolver:
            resolver.cache.clear()
        audit(f"rule.add.{action}", f"{kind} {d} groups={b.get('groups')} client={cid}")
        return jsonify(ok=True, id=rid)

    @app.patch("/api/rules/<int:rid>")
    def rules_edit(rid):
        b = body()
        if "enabled" in b:
            db.execute("UPDATE rules SET enabled=? WHERE id=?", (int(bool(b["enabled"])), rid))
        if "comment" in b:
            db.execute("UPDATE rules SET comment=? WHERE id=?", (str(b["comment"])[:200], rid))
        if "groups" in b:
            db.execute("DELETE FROM rule_groups WHERE rule_id=?", (rid,))
            for g in b["groups"]:
                db.execute("INSERT OR IGNORE INTO rule_groups VALUES (?,?)", (rid, int(g)))
        engine.policy_changed()
        audit("rule.edit", f"#{rid} {b}")
        return jsonify(ok=True)

    @app.delete("/api/rules/<int:rid>")
    def rules_del(rid):
        r = db.one("SELECT * FROM rules WHERE id=?", (rid,))
        db.execute("DELETE FROM rules WHERE id=?", (rid,))
        db.execute("DELETE FROM rule_groups WHERE rule_id=?", (rid,))
        engine.policy_changed()
        audit("rule.delete", r and f"{r['action']} {r['domain']}")
        return jsonify(ok=True)

    # ------------------------------------------------------------------ groups
    @app.get("/api/groups")
    def groups_list():
        rows = db.rows("SELECT * FROM groups ORDER BY id")
        for g in rows:
            g["clients"] = db.scalar("SELECT COUNT(*) FROM client_groups WHERE group_id=?", (g["id"],))
            g["rules"] = db.scalar("SELECT COUNT(*) FROM rule_groups WHERE group_id=?", (g["id"],))
        return jsonify(rows)

    @app.post("/api/groups")
    def groups_add():
        b = body()
        name = (b.get("name") or "").strip()
        if not name:
            raise ApiError("name required")
        db.execute("INSERT INTO groups(name, description) VALUES (?,?)", (name[:60], b.get("description", "")[:200]))
        engine.policy_changed()
        audit("group.add", name)
        return jsonify(ok=True)

    @app.patch("/api/groups/<int:gid>")
    def groups_edit(gid):
        b = body()
        for f in ("name", "description"):
            if f in b:
                db.execute(f"UPDATE groups SET {f}=? WHERE id=?", (str(b[f])[:200], gid))
        for f in ("enabled", "use_gravity", "use_learned"):
            if f in b:
                db.execute(f"UPDATE groups SET {f}=? WHERE id=?", (int(bool(b[f])), gid))
        engine.policy_changed()
        audit("group.edit", f"#{gid} {b}")
        return jsonify(ok=True)

    @app.delete("/api/groups/<int:gid>")
    def groups_del(gid):
        if gid == 0:
            raise ApiError("the Default group cannot be deleted")
        for sql in ("DELETE FROM groups WHERE id=?", "DELETE FROM client_groups WHERE group_id=?",
                    "DELETE FROM rule_groups WHERE group_id=?", "DELETE FROM adlist_groups WHERE group_id=?",
                    "DELETE FROM controls WHERE target_type='group' AND target_id=?"):
            db.execute(sql, (gid,))
        engine.policy_changed()
        audit("group.delete", gid)
        return jsonify(ok=True)

    # ------------------------------------------------------------------ clients (configured devices)
    def client_json(c):
        c = dict(c)
        c["groups"] = sorted(c.get("groups") or db_groups(c["id"]))
        c["paused_left_s"] = max(0, int(c["paused_until"] - time.time()))
        return c

    def db_groups(cid):
        return [r["group_id"] for r in db.rows("SELECT group_id FROM client_groups WHERE client_id=?", (cid,))]

    def ensure_client(ip, name=""):
        c = pol.find_client(ip)
        if c:
            return c["id"]
        mac = pol.arp.get(ip) or (db.one("SELECT mac FROM devices WHERE ip=?", (ip,)) or {}).get("mac", "")
        ident = mac or ip
        dev = db.one("SELECT hostname FROM devices WHERE ip=?", (ip,)) or {}
        db.execute("INSERT OR IGNORE INTO clients(ident, name) VALUES (?,?)", (ident, name or dev.get("hostname") or ip))
        engine.policy_changed()
        return db.scalar("SELECT id FROM clients WHERE ident=?", (ident,))

    def valid_ident(s):
        s = (s or "").strip().lower()
        if re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", s):
            return s
        try:
            return str(ipaddress.ip_address(s))
        except ValueError:
            raise ApiError("client must be an IP address or MAC (aa:bb:cc:dd:ee:ff)")

    @app.get("/api/clients")
    def clients_list():
        out = []
        for c in db.rows("SELECT * FROM clients ORDER BY name"):
            c["groups"] = db_groups(c["id"])
            c["paused_left_s"] = max(0, int(c["paused_until"] - time.time()))
            dev = db.one("SELECT * FROM devices WHERE ip=? OR mac=? ORDER BY last_seen DESC", (c["ident"], c["ident"]))
            c["device"] = dev
            out.append(c)
        return jsonify(out)

    @app.post("/api/clients")
    def clients_add():
        b = body()
        ident = valid_ident(b.get("ident"))
        db.execute("INSERT OR IGNORE INTO clients(ident, name, comment) VALUES (?,?,?)",
                   (ident, (b.get("name") or ident)[:60], b.get("comment", "")[:200]))
        cid = db.scalar("SELECT id FROM clients WHERE ident=?", (ident,))
        for g in b.get("groups") or []:
            db.execute("INSERT OR IGNORE INTO client_groups VALUES (?,?)", (cid, int(g)))
        engine.policy_changed()
        audit("client.add", ident)
        return jsonify(ok=True, id=cid)

    @app.patch("/api/clients/<int:cid>")
    def clients_edit(cid):
        b = body()
        for f in ("name", "comment"):
            if f in b:
                db.execute(f"UPDATE clients SET {f}=? WHERE id=?", (str(b[f])[:200], cid))
        if "blocking" in b:
            db.execute("UPDATE clients SET blocking=? WHERE id=?", (int(bool(b["blocking"])), cid))
        if "pause_minutes" in b:
            m = int(b["pause_minutes"])
            db.execute("UPDATE clients SET paused_until=? WHERE id=?", (int(time.time() + m * 60) if m > 0 else 0, cid))
        if "groups" in b:
            db.execute("DELETE FROM client_groups WHERE client_id=?", (cid,))
            for g in b["groups"]:
                db.execute("INSERT OR IGNORE INTO client_groups VALUES (?,?)", (cid, int(g)))
        engine.policy_changed()
        if resolver:
            resolver.cache.clear()
        audit("client.edit", f"#{cid} {b}")
        return jsonify(ok=True)

    @app.delete("/api/clients/<int:cid>")
    def clients_del(cid):
        for sql in ("DELETE FROM clients WHERE id=?", "DELETE FROM client_groups WHERE client_id=?",
                    "DELETE FROM controls WHERE target_type='client' AND target_id=?"):
            db.execute(sql, (cid,))
        for r in db.rows("SELECT id FROM rules WHERE client_id=?", (cid,)):
            db.execute("DELETE FROM rule_groups WHERE rule_id=?", (r["id"],))
        db.execute("DELETE FROM rules WHERE client_id=?", (cid,))
        engine.policy_changed()
        audit("client.delete", cid)
        return jsonify(ok=True)

    # ------------------------------------------------------------------ network devices
    @app.get("/api/devices")
    def devices():
        day = int(time.time()) - 86400
        counts = {r["client"]: r for r in db.rows(
            f"SELECT client, COUNT(*) q, SUM({STATUS_GROUPS['blocked']}) b FROM queries WHERE ts>=? GROUP BY client", (day,))}
        internet_off = {r["target_id"] for r in db.rows(
            "SELECT target_id FROM controls WHERE target_type='client' AND block_all=1 AND scheduled=0 AND enabled=1")}
        out, active_mb = [], set(pol.active_mac_blocks())
        for d in db.rows("SELECT * FROM devices ORDER BY last_seen DESC"):
            c = pol.find_client(d["ip"])
            d["private_mac"] = is_private_mac(d["mac"]) if d["mac"] else False
            d["q24"] = (counts.get(d["ip"]) or {}).get("q", 0)
            d["b24"] = (counts.get(d["ip"]) or {}).get("b", 0) or 0
            d["client"] = client_json(c) if c else None
            d["internet_off"] = bool(c and c["id"] in internet_off)
            d["mac_block"] = next((dict(b, active=b["mac"] in active_mb) for b in pol.mac_blocks if d["mac"] and b["mac"] == d["mac"]), None)
            out.append(d)
        return jsonify(out)

    @app.post("/api/devices/<ip>/pause")
    def device_pause(ip):
        cid = ensure_client(ip)
        m = int(body().get("minutes", 15))
        db.execute("UPDATE clients SET paused_until=? WHERE id=?", (int(time.time() + m * 60) if m > 0 else 0, cid))
        engine.policy_changed()
        audit("device.pause", f"{ip} {m}m")
        return jsonify(ok=True)

    @app.post("/api/devices/<ip>/internet")
    def device_internet(ip):
        cid = ensure_client(ip)
        off = bool(body().get("off", True))
        db.execute("DELETE FROM controls WHERE target_type='client' AND target_id=? AND block_all=1 AND scheduled=0",
                   (cid,))
        if off:
            db.execute("INSERT INTO controls(name,target_type,target_id,block_all) VALUES (?,?,?,1)",
                       (f"Internet off: {pol.by_id.get(cid, {}).get('name', ip)}", "client", cid))
        engine.policy_changed()
        if resolver:
            resolver.cache.clear()
        audit("device.internet", f"{ip} {'OFF' if off else 'ON'}")
        return jsonify(ok=True)

    @app.post("/api/devices/<ip>/block")
    def device_block(ip):
        b = body()
        cid = ensure_client(ip)
        d = clean_domain(b.get("domain"), b.get("kind", "wildcard"))
        engine.add_rule(d, b.get("action", "deny"), b.get("kind", "wildcard"), (), cid, f"device rule for {ip}")
        if resolver:
            resolver.cache.clear()
        audit("device.rule", f"{ip} {b.get('action', 'deny')} {d}")
        return jsonify(ok=True)

    @app.post("/api/devices/<ip>/name")
    def device_name(ip):
        cid = ensure_client(ip, body().get("name", ""))
        db.execute("UPDATE clients SET name=? WHERE id=?", ((body().get("name") or ip)[:60], cid))
        engine.policy_changed()
        return jsonify(ok=True, id=cid)

    @app.delete("/api/devices/<ip>")
    def device_forget(ip):
        db.execute("DELETE FROM devices WHERE ip=?", (ip,))
        return jsonify(ok=True)

    # ------------------------------------------------------------------ services & schedules
    @app.get("/api/services")
    def services():
        return jsonify(catalog())

    @app.get("/api/controls")
    def controls_list():
        out = []
        for c in db.rows("SELECT * FROM controls ORDER BY created DESC"):
            c["services"] = json.loads(c["services"] or "[]")
            out.append(c)
        return jsonify(out)

    def control_values(b):
        tt = b.get("target_type", "all")
        if tt not in ("all", "group", "client"):
            raise ApiError("bad target")
        svcs = [s for s in b.get("services") or [] if s in SERVICES]
        if not svcs and not b.get("block_all"):
            raise ApiError("choose at least one service or 'block all internet'")
        days = "".join(sorted({d for d in str(b.get("days", "0123456")) if d in "0123456"}))
        return (str(b.get("name") or "Control")[:60], tt, int(b.get("target_id") or 0), json.dumps(svcs),
                int(bool(b.get("block_all"))), int(bool(b.get("scheduled"))), days or "0123456",
                settings._hhmm(b.get("start", "00:00")), settings._hhmm(b.get("end", "23:59")))

    @app.post("/api/controls")
    def controls_add():
        v = control_values(body())
        db.execute("INSERT INTO controls(name,target_type,target_id,services,block_all,scheduled,days,start,end) "
                   "VALUES (?,?,?,?,?,?,?,?,?)", v)
        engine.policy_changed()
        if resolver:
            resolver.cache.clear()
        audit("control.add", v[0])
        return jsonify(ok=True)

    @app.patch("/api/controls/<int:xid>")
    def controls_edit(xid):
        b = body()
        if set(b) == {"enabled"}:
            db.execute("UPDATE controls SET enabled=? WHERE id=?", (int(bool(b["enabled"])), xid))
        else:
            v = control_values(b)
            db.execute("UPDATE controls SET name=?,target_type=?,target_id=?,services=?,block_all=?,scheduled=?,"
                       "days=?,start=?,end=? WHERE id=?", (*v, xid))
        engine.policy_changed()
        if resolver:
            resolver.cache.clear()
        audit("control.edit", f"#{xid}")
        return jsonify(ok=True)

    @app.delete("/api/controls/<int:xid>")
    def controls_del(xid):
        db.execute("DELETE FROM controls WHERE id=?", (xid,))
        engine.policy_changed()
        audit("control.delete", xid)
        return jsonify(ok=True)

    # ------------------------------------------------------------------ adlists / gravity
    @app.get("/api/adlists")
    def adlists():
        ag = defaultdict(list)
        for x in db.rows("SELECT * FROM adlist_groups"):
            ag[x["adlist_id"]].append(x["group_id"])
        rows = db.rows("SELECT * FROM adlists ORDER BY id")
        for r in rows:
            r["groups"] = ag.get(r["id"], [])
        return jsonify(rows)

    @app.post("/api/adlists")
    def adlists_add():
        b = body()
        url = (b.get("url") or "").strip()
        if not re.match(r"^https?://\S+$", url):
            raise ApiError("URL must start with http:// or https://")
        db.execute("INSERT OR IGNORE INTO adlists(url, comment) VALUES (?,?)", (url, b.get("comment", "")[:200]))
        lid = db.scalar("SELECT id FROM adlists WHERE url=?", (url,))
        for g in b.get("groups") or []:
            db.execute("INSERT OR IGNORE INTO adlist_groups VALUES (?,?)", (lid, int(g)))
        audit("adlist.add", url)
        return jsonify(ok=True, id=lid, note="Run 'Update gravity' to download it")

    @app.patch("/api/adlists/<int:lid>")
    def adlists_edit(lid):
        b = body()
        if "enabled" in b:
            db.execute("UPDATE adlists SET enabled=? WHERE id=?", (int(bool(b["enabled"])), lid))
            if not b["enabled"]:
                engine.lists.pop(lid, None)
            else:
                from .blocklist import load_list
                engine.lists[lid] = frozenset(load_list(engine._list_path(lid)))
        if "comment" in b:
            db.execute("UPDATE adlists SET comment=? WHERE id=?", (str(b["comment"])[:200], lid))
        if "groups" in b:
            db.execute("DELETE FROM adlist_groups WHERE adlist_id=?", (lid,))
            for g in b["groups"]:
                db.execute("INSERT OR IGNORE INTO adlist_groups VALUES (?,?)", (lid, int(g)))
        engine.policy_changed()
        if resolver:
            resolver.cache.clear()
        audit("adlist.edit", f"#{lid} {b}")
        return jsonify(ok=True)

    @app.delete("/api/adlists/<int:lid>")
    def adlists_del(lid):
        db.execute("DELETE FROM adlists WHERE id=?", (lid,))
        db.execute("DELETE FROM adlist_groups WHERE adlist_id=?", (lid,))
        engine.lists.pop(lid, None)
        engine.policy_changed()
        audit("adlist.delete", lid)
        return jsonify(ok=True)

    @app.post("/api/gravity/update")
    def gravity_update():
        if engine.busy:
            raise ApiError("busy: " + engine.busy, 409)

        def job():
            engine.update_gravity()
            engine.retrain()
            if resolver:
                resolver.cache.clear()
        threading.Thread(target=job, daemon=True).start()
        audit("gravity.update")
        return jsonify(ok=True)

    @app.get("/api/gravity/status")
    def gravity_status():
        return jsonify(busy=engine.busy, log=list(engine.gravity_log), size=engine.gravity_size,
                       unique=len(engine.gravity_union()) if not engine.busy else None,
                       updated=int(db.get_meta("gravity_updated", 0) or 0))

    # ------------------------------------------------------------------ local DNS
    @app.get("/api/localdns")
    def localdns():
        return jsonify(db.rows("SELECT * FROM local_dns ORDER BY type, name"))

    @app.post("/api/localdns")
    def localdns_add():
        b = body()
        t = b.get("type", "A")
        name = clean_domain(b.get("name"))
        val = (b.get("value") or "").strip()
        if t == "A":
            ipaddress.IPv4Address(val)
        elif t == "AAAA":
            ipaddress.IPv6Address(val)
        elif t == "CNAME":
            val = clean_domain(val)
        else:
            raise ApiError("type must be A, AAAA or CNAME")
        db.execute("INSERT OR IGNORE INTO local_dns(name,type,value) VALUES (?,?,?)", (name, t, val))
        engine.reload_local()
        audit("localdns.add", f"{name} {t} {val}")
        return jsonify(ok=True)

    @app.delete("/api/localdns/<int:rid>")
    def localdns_del(rid):
        db.execute("DELETE FROM local_dns WHERE id=?", (rid,))
        engine.reload_local()
        audit("localdns.delete", rid)
        return jsonify(ok=True)

    # ------------------------------------------------------------------ search / simulate
    @app.get("/api/search")
    def search():
        d = clean_domain(request.args.get("domain"))
        ip = request.args.get("client") or ""
        lists = []
        rows = {a["id"]: a for a in db.rows("SELECT id,url,enabled FROM adlists")}
        for lid, s in engine.lists.items():
            hit = suffix_match(d, s)
            if hit:
                lists.append({"id": lid, "url": rows.get(lid, {}).get("url"), "match": hit})
        rules = []
        for r in db.rows("SELECT * FROM rules"):
            if (r["kind"] == "exact" and r["domain"] == d) or \
               (r["kind"] == "wildcard" and (d == r["domain"] or d.endswith("." + r["domain"]))):
                rules.append(r)
            elif r["kind"] == "regex":
                try:
                    if re.search(r["domain"], d):
                        rules.append(r)
                except re.error:
                    pass
        learned = db.one("SELECT * FROM blocks WHERE domain=?", (d,))
        score, reasons, protected = engine.classifier.score(d)
        out = dict(domain=d, lists=lists, rules=rules, learned=learned, score=score, reasons=reasons,
                   protected=protected, services=[k for k, v in SERVICES.items() if suffix_match(d, set(v[2]))])
        sim = []
        if ip:
            targets = [ip]
        else:
            targets = ["0.0.0.0"]
            for c in pol.by_id.values():
                if re.match(r"^[0-9a-f:]{17}$", c["ident"]):
                    dev = db.one("SELECT ip FROM devices WHERE mac=? ORDER BY last_seen DESC", (c["ident"],))
                    if dev:
                        targets.append(dev["ip"])
                else:
                    targets.append(c["ident"])
        for t in targets[:30]:
            dec = engine.decide(d, "A", t, dry=True)
            c = pol.find_client(t)
            sim.append({"client": t, "name": (c and c["name"]) or ("unconfigured device" if t == "0.0.0.0" else t),
                        "blocked": dec.block, "status": dec.status, "reason": dec.reason})
        out["simulation"] = sim
        return jsonify(out)

    # ------------------------------------------------------------------ settings
    @app.get("/api/settings")
    def settings_get():
        return jsonify(values=settings.current(cfg), web_user=cfg.web.username,
                       default_password=not db.get_meta("password_hash") and cfg.web.password == "change-me")

    @app.post("/api/settings")
    def settings_set():
        clean = settings.apply(cfg, engine, db, body())
        if resolver:
            resolver.cache.clear()
        audit("settings", clean)
        return jsonify(ok=True, applied=clean)

    @app.post("/api/settings/password")
    def settings_password():
        b = body()
        if not password_ok(b.get("current")):
            raise ApiError("current password is wrong", 403)
        new = b.get("new") or ""
        if len(new) < 8:
            raise ApiError("new password must be at least 8 characters")
        db.set_meta("password_hash", generate_password_hash(new))
        audit("password.change")
        return jsonify(ok=True)

    # ------------------------------------------------------------------ system
    @app.get("/api/system")
    def system():
        info = system_info(cfg.storage.data_dir)
        info.update(
            version=__version__, service_uptime_s=int(time.time() - engine.started),
            engine=dict(engine.stats), cache_entries=len(resolver.cache.data) if resolver else 0,
            upstream_ms={k: round(v, 1) for k, v in (resolver.upstream_ms if resolver else {}).items()},
            upstream_fail=resolver.upstream_fail if resolver else {}, upstreams=cfg.dns.upstreams,
            gravity_updated=int(db.get_meta("gravity_updated", 0) or 0),
            model_trained=int(db.get_meta("model_trained", 0) or 0),
            queries_logged=db.scalar("SELECT COUNT(*) FROM queries"))
        return jsonify(info)

    @app.post("/api/system/action")
    def system_action():
        a = body().get("action")
        audit("system." + str(a))
        if a == "flush_cache":
            if resolver:
                resolver.cache.clear()
        elif a == "flush_log":
            db.execute("DELETE FROM queries")
        elif a == "restart":
            threading.Timer(1.0, lambda: os._exit(3)).start()   # systemd Restart=always brings us back
        elif a in ("reboot", "poweroff"):
            import subprocess
            threading.Timer(1.0, lambda: subprocess.run(["sudo", "-n", "/usr/bin/systemctl", a])).start()
        else:
            raise ApiError("unknown action")
        return jsonify(ok=True)

    @app.get("/api/messages")
    def messages():
        msgs = []
        if not db.get_meta("password_hash") and cfg.web.password == "change-me":
            msgs.append(("danger", "The admin password is still the default. Change it in Settings."))
        for a in db.rows("SELECT id,url,status FROM adlists WHERE enabled=1 AND status LIKE 'error%'"):
            msgs.append(("warning", f"Adlist #{a['id']} failed to download: {a['status']}"))
        if not engine.classifier.trained:
            msgs.append(("info", "The AI model is not trained yet. It trains automatically after the first adlist update."))
        info = system_info(cfg.storage.data_dir)
        if info["cpu_temp_c"] and info["cpu_temp_c"] > 75:
            msgs.append(("warning", f"CPU temperature is high ({info['cpu_temp_c']} °C). Check the Active Cooler."))
        if resolver:
            for up, n in resolver.upstream_fail.items():
                if n > 20:
                    msgs.append(("warning", f"Upstream {up} failed {n} times since start."))
        if info["disk_total"] and info["disk_used"] / info["disk_total"] > 0.9:
            msgs.append(("warning", "Disk is over 90% full. Lower log retention or flush the query log."))
        if engine.paused:
            msgs.append(("warning", "Ad blocking is currently DISABLED (MAC blocks and the app firewall still apply)."))
        if firewall and cfg.firewall.mode == "bridge" and firewall.last_error:
            msgs.append(("danger", f"Firewall (bridge mode) could not be applied: {firewall.last_error}"))
        return jsonify([{"level": l, "text": t} for l, t in msgs])

    @app.get("/api/audit")
    def audit_log():
        return jsonify(db.rows("SELECT * FROM audit ORDER BY ts DESC LIMIT ?", (int(request.args.get("limit", 300)),)))

    # ------------------------------------------------------------------ firewall: MAC blocking
    def mb_values(b):
        from .settings import mac as norm_mac
        return (norm_mac(b.get("mac")), str(b.get("name") or "")[:60], str(b.get("comment") or "")[:200],
                int(bool(b.get("scheduled"))),
                "".join(sorted({d for d in str(b.get("days", "0123456")) if d in "0123456"})) or "0123456",
                settings._hhmm(b.get("start", "22:00")), settings._hhmm(b.get("end", "06:00")))

    def fw_changed():
        engine.policy_changed()
        if firewall:
            firewall.refresh(force=True)
        elif resolver:
            resolver.cache.clear()

    @app.get("/api/macblocks")
    def macblocks():
        active = set(pol.active_mac_blocks())
        devs = {d["mac"]: d for d in db.rows("SELECT * FROM devices WHERE mac!=''")}
        rows = db.rows("SELECT * FROM mac_blocks ORDER BY created DESC")
        for r in rows:
            r["active"] = bool(r["enabled"]) and r["mac"] in active
            r["device"] = devs.get(r["mac"])
        return jsonify(rows)

    @app.post("/api/macblocks")
    def macblocks_add():
        v = mb_values(body())
        if db.scalar("SELECT id FROM mac_blocks WHERE mac=?", (v[0],)):
            db.execute("UPDATE mac_blocks SET name=?,comment=?,scheduled=?,days=?,start=?,end=?,enabled=1 WHERE mac=?",
                       (*v[1:], v[0]))
        else:
            db.execute("INSERT INTO mac_blocks(mac,name,comment,scheduled,days,start,end) VALUES (?,?,?,?,?,?,?)", v)
        fw_changed()
        audit("firewall.mac.block", f"{v[0]} {v[1]} {'scheduled ' + v[5] + '-' + v[6] if v[3] else 'always'}")
        return jsonify(ok=True)

    @app.patch("/api/macblocks/<int:bid>")
    def macblocks_edit(bid):
        b = body()
        if set(b) == {"enabled"}:
            db.execute("UPDATE mac_blocks SET enabled=? WHERE id=?", (int(bool(b["enabled"])), bid))
        else:
            v = mb_values(b)
            db.execute("UPDATE mac_blocks SET mac=?,name=?,comment=?,scheduled=?,days=?,start=?,end=? WHERE id=?", (*v, bid))
        fw_changed()
        audit("firewall.mac.edit", f"#{bid} {b}")
        return jsonify(ok=True)

    @app.delete("/api/macblocks/<int:bid>")
    def macblocks_del(bid):
        r = db.one("SELECT mac FROM mac_blocks WHERE id=?", (bid,))
        db.execute("DELETE FROM mac_blocks WHERE id=?", (bid,))
        fw_changed()
        audit("firewall.mac.unblock", r and r["mac"])
        return jsonify(ok=True)

    # ------------------------------------------------------------------ firewall: per-device app control
    @app.get("/api/appfw")
    def appfw():
        rules = defaultdict(dict)
        for r in db.rows("SELECT * FROM app_rules"):
            rules[r["client_id"]][r["app"]] = r["mode"]
        curf = {r["client_id"]: r for r in db.rows("SELECT * FROM curfews")}
        clients = db.rows("SELECT id, name, ident FROM clients ORDER BY name")
        for c in clients:
            dev = db.one("SELECT ip, last_seen FROM devices WHERE ip=? OR mac=? ORDER BY last_seen DESC",
                         (c["ident"], c["ident"]))
            c["ip"] = dev["ip"] if dev else (c["ident"] if "." in c["ident"] else "")
        return jsonify(apps=catalog(), categories=CATEGORY_LABELS, category_order=list(CATEGORY_LABELS), clients=clients,
                       rules={str(k): v for k, v in rules.items()}, curfews={str(k): v for k, v in curf.items()})

    def check_target(cid):
        cid = int(cid or 0)
        if cid and not db.scalar("SELECT id FROM clients WHERE id=?", (cid,)):
            raise ApiError("unknown device")
        return cid

    @app.post("/api/appfw/rule")
    def appfw_rule():
        b = body()
        cid, mode = check_target(b.get("client_id")), b.get("mode") or ""
        apps = b.get("apps") or ([b["app"]] if b.get("app") else [])
        if b.get("category"):
            apps = [k for k, v in SERVICES.items() if v[1] == b["category"]]
        if not apps or any(a not in SERVICES for a in apps):
            raise ApiError("unknown app")
        if mode not in ("", "allow", "block", "curfew"):
            raise ApiError("mode must be allow, block, curfew or empty (inherit)")
        for a in apps:
            if mode:
                db.execute("INSERT OR REPLACE INTO app_rules VALUES (?,?,?)", (cid, a, mode))
            else:
                db.execute("DELETE FROM app_rules WHERE client_id=? AND app=?", (cid, a))
        fw_changed()
        audit("firewall.app", f"client={cid or 'all'} {','.join(apps)} -> {mode or 'inherit'}")
        return jsonify(ok=True)

    @app.post("/api/appfw/curfew")
    def appfw_curfew():
        b = body()
        cid = check_target(b.get("client_id"))
        if b.get("inherit") and cid:
            db.execute("DELETE FROM curfews WHERE client_id=?", (cid,))
        else:
            days = "".join(sorted({d for d in str(b.get("days", "0123456")) if d in "0123456"})) or "0123456"
            db.execute("INSERT OR REPLACE INTO curfews VALUES (?,?,?,?,?)",
                       (cid, settings._hhmm(b.get("start", "22:00")), settings._hhmm(b.get("end", "06:00")),
                        days, int(bool(b.get("enabled", True)))))
        fw_changed()
        audit("firewall.curfew", f"client={cid or 'all'} {b}")
        return jsonify(ok=True)

    @app.get("/api/firewall/status")
    def fw_status():
        st = firewall.status() if firewall else {"mode": cfg.firewall.mode}
        day = int(time.time()) - 86400
        st["blocked_24h"] = {r["status"]: r["c"] for r in db.rows(
            f"SELECT status, COUNT(*) c FROM queries WHERE ts>=? AND {STATUS_GROUPS['firewall']} GROUP BY status", (day,))}
        return jsonify(st)

    @app.post("/api/firewall/settings")
    def fw_settings():
        b = {("fw_" + k): v for k, v in body().items()}
        clean = settings.apply(cfg, engine, db, b)
        if firewall:
            if cfg.firewall.mode == "dns":
                firewall.remove()
                firewall.last_applied = 0
            firewall.refresh(force=True)
        audit("firewall.settings", clean)
        return jsonify(ok=True, status=firewall.status() if firewall else {})

    # ------------------------------------------------------------------ teleporter (backup / restore)
    TABLES = ("groups", "clients", "client_groups", "rules", "rule_groups", "adlists", "adlist_groups",
              "controls", "local_dns", "feedback", "mac_blocks", "app_rules", "curfews")

    @app.get("/api/teleporter/export")
    def export():
        data = {t: db.rows(f"SELECT * FROM {t}") for t in TABLES}
        data["learned"] = db.rows("SELECT * FROM blocks")
        data["settings"] = json.loads(db.get_meta("settings", "{}"))
        data["meta"] = {"version": __version__, "exported": int(time.time())}
        audit("teleporter.export")
        name = time.strftime("smart-piehole-backup-%Y%m%d-%H%M.json")
        return Response(json.dumps(data, indent=1), mimetype="application/json",
                        headers={"Content-Disposition": f"attachment; filename={name}"})

    @app.post("/api/teleporter/import")
    def import_():
        data = body()
        if "meta" not in data:
            raise ApiError("not a Smart PieHOLE backup")
        with db.lock:
            for t in TABLES:
                if t in data:
                    db.conn.execute(f"DELETE FROM {t}")
                    for row in data[t]:
                        cols = ",".join(row)
                        db.conn.execute(f"INSERT OR REPLACE INTO {t}({cols}) VALUES ({','.join('?' * len(row))})",
                                        tuple(row.values()))
            if "learned" in data:
                db.conn.execute("DELETE FROM blocks")
                for r in data["learned"]:
                    db.conn.execute("INSERT OR REPLACE INTO blocks VALUES (?,?,?,?,?)",
                                    (r["domain"], r["source"], r["score"], r["reason"], r["added_at"]))
            db.conn.execute("INSERT OR IGNORE INTO groups(id,name) VALUES (0,'Default')")
            db.conn.commit()
        if data.get("settings"):
            settings.apply(cfg, engine, db, data["settings"])
        engine.custom = {r["domain"]: r["source"] for r in db.blocks()}
        engine.reload_local()
        engine.policy_changed()
        audit("teleporter.import", {t: len(data.get(t, [])) for t in TABLES})
        return jsonify(ok=True, note="Run 'Update gravity' if adlists changed")

    return app


def run(cfg, engine, db, frontend=None, firewall=None):
    from werkzeug.serving import make_server
    srv = make_server(cfg.web.host, cfg.web.port, create_app(cfg, engine, db, frontend, firewall), threaded=True)
    threading.Thread(target=srv.serve_forever, name="web", daemon=True).start()
    log.info("admin console on http://%s:%s", cfg.web.host, cfg.web.port)
    return srv
