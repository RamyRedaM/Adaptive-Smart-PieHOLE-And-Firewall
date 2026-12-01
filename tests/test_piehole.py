# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""Run: python -m pytest -q tests/"""
import json
import time

import pytest
from dnslib import QTYPE, RR, A, CNAME, DNSRecord
from dnslib.server import BaseResolver, DNSServer

from piehole import blocklist, config
from piehole.db import Database
from piehole.dns_server import DNSFrontEnd, QuietLogger
from piehole.engine import Engine
from piehole.policy import schedule_active


# ---------------- parsing / matching ----------------
@pytest.mark.parametrize("line,expected", [
    ("0.0.0.0 ads.example.com", "ads.example.com"),
    ("127.0.0.1 tracker.net # comment", "tracker.net"),
    ("||adserver.io^", "adserver.io"),
    ("||adserver.io^$third-party", None),
    ("*.pixel.biz", "pixel.biz"),
    ("plain-domain.org", "plain-domain.org"),
    ("# comment", None),
    ("0.0.0.0 localhost", None),
    ("@@||allowed.com^", None),
])
def test_parse_line(line, expected):
    assert blocklist.parse_line(line) == expected


def test_suffix_match():
    s = {"doubleclick.net", "ads.example.com"}
    assert blocklist.suffix_match("stats.g.doubleclick.net", s) == "doubleclick.net"
    assert blocklist.suffix_match("example.com", s) is None
    assert blocklist.suffix_match("x.ads.example.com", s) == "ads.example.com"


def test_schedule_overnight():
    # Monday 23:00 and Tuesday 05:00 inside a Mon-only 22:00-06:00 window, Tuesday 07:00 outside
    c = {"scheduled": 1, "start": "22:00", "end": "06:00", "days": "0"}
    mon_23 = time.mktime((2026, 11, 30, 23, 0, 0, 0, 0, -1))
    tue_05 = time.mktime((2026, 12, 1, 5, 0, 0, 0, 0, -1))
    tue_07 = time.mktime((2026, 12, 1, 7, 0, 0, 0, 0, -1))
    assert schedule_active(c, mon_23) and schedule_active(c, tue_05) and not schedule_active(c, tue_07)


# ---------------- full stack ----------------
class FakeUpstream(BaseResolver):
    def resolve(self, request, handler):
        reply = request.reply()
        q = str(request.q.qname)
        if q.startswith("metrics.shop.test"):
            reply.add_answer(RR(request.q.qname, QTYPE.CNAME, rdata=CNAME("tracker.adnet.com."), ttl=300))
            reply.add_answer(RR("tracker.adnet.com.", QTYPE.A, rdata=A("6.6.6.6"), ttl=300))
        else:
            reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("1.2.3.4"), ttl=300))
        return reply


ADS = ["doubleclick.net", "adnet.com", "ads.alpha.com", "ads.beta.com", "tracking.gamma.io",
       "pixel.delta.com", "adserver.epsilon.net", "telemetry.zeta.com", "analytics.eta.org",
       "banner.theta.com", "adx.iota.net", "ad.kappa.com"] + [f"ads{i}.adfarm{i}.com" for i in range(300)]
BENIGN = ["google.com", "bbc.co.uk", "wikipedia.org", "weather.com", "github.com", "shop.test",
          "news.com", "mail.com", "bank.ae", "cooking.com"] + [f"site{i}.com" for i in range(300)]
KID, DAD = "192.168.1.50", "192.168.1.60"


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    up = DNSServer(FakeUpstream(), port=55399, address="127.0.0.1", logger=QuietLogger())
    up.start_thread()
    cfg = config.load(None, {
        "dns": {"listen_address": "127.0.0.1", "listen_port": 55353, "upstreams": ["127.0.0.1#55399"]},
        "storage": {"data_dir": str(d)}, "learning": {"protect_top_n": 50},
        "hardware": {"enabled": False}, "gravity": {"sources": ["https://example.invalid/list.txt"]},
    })
    db = Database(str(d))
    eng = Engine(cfg, db)
    eng.load()
    lid = db.scalar("SELECT id FROM adlists")
    eng.lists = {lid: frozenset(ADS)}
    eng.classifier.train(ADS, BENIGN)
    eng.policy_changed()
    fe = DNSFrontEnd(cfg, eng, db)
    fe.start()
    from piehole.web import create_app
    app = create_app(cfg, eng, db, fe).test_client()
    yield eng, db, app, fe
    fe.stop()
    up.stop()
    db.close()


def ask(name, qtype="A"):
    return DNSRecord.parse(DNSRecord.question(name, qtype).send("127.0.0.1", 55353, timeout=3))


def answer(rec):
    return [str(r.rdata) for r in rec.rr]


def login(app):
    r = app.post("/api/auth/login", json={"username": "admin", "password": "change-me"})
    assert r.status_code == 200
    return {"X-Requested-With": "SmartPieHOLE"}


def test_dns_basic_and_gravity(stack):
    assert answer(ask("www.wikipedia.org")) == ["1.2.3.4"]
    assert answer(ask("stats.g.doubleclick.net")) == ["0.0.0.0"]
    assert answer(ask("stats.g.doubleclick.net", "AAAA")) == ["::"]


def test_auto_learn_and_cname(stack):
    eng, db, *_ = stack
    assert answer(ask("adserver.brandnewads.xyz")) == ["0.0.0.0"]
    assert eng.custom.get("adserver.brandnewads.xyz") == "learned"
    assert answer(ask("metrics.shop.test")) == ["0.0.0.0"]
    assert eng.custom.get("metrics.shop.test") == "cname"


def test_auth_and_csrf(stack):
    *_, app, _fe = stack
    assert app.get("/api/stats/summary").status_code == 401
    assert app.post("/api/auth/login", json={"password": "nope"}).status_code == 401
    h = login(app)
    assert app.post("/api/blocking", json={"seconds": 0}).status_code == 403   # no CSRF header
    assert app.post("/api/blocking", json={"seconds": 0}, headers=h).status_code == 200


def test_per_device_rule(stack):
    eng, db, app, _ = stack
    h = login(app)
    r = app.post("/api/clients", json={"ident": KID, "name": "Omar iPad"}, headers=h).get_json()
    cid = r["id"]
    assert app.post("/api/rules", json={"domain": "roblox.com", "kind": "wildcard", "action": "deny",
                                        "client_id": cid}, headers=h).status_code == 200
    assert eng.decide("www.roblox.com", "A", KID).block
    assert not eng.decide("www.roblox.com", "A", DAD).block


def test_group_service_and_schedule(stack):
    eng, db, app, _ = stack
    h = login(app)
    app.post("/api/groups", json={"name": "Kids"}, headers=h)
    gid = db.scalar("SELECT id FROM groups WHERE name='Kids'")
    cid = db.scalar("SELECT id FROM clients WHERE ident=?", (KID,))
    app.patch(f"/api/clients/{cid}", json={"groups": [gid]}, headers=h)
    app.post("/api/controls", json={"name": "No TikTok", "target_type": "group", "target_id": gid,
                                    "services": ["tiktok"]}, headers=h)
    d = eng.decide("v16.tiktokcdn.com", "A", KID)
    assert d.block and d.status == "blocked-service"
    assert not eng.decide("v16.tiktokcdn.com", "A", DAD).block
    # internet off for the kid
    app.post(f"/api/devices/{KID}/internet", json={"off": True}, headers=h)
    assert eng.decide("www.wikipedia.org", "A", KID).status == "blocked-schedule"
    app.post(f"/api/devices/{KID}/internet", json={"off": False}, headers=h)
    assert not eng.decide("www.wikipedia.org", "A", KID).block


def test_allow_beats_gravity_and_device_pause(stack):
    eng, db, app, _ = stack
    h = login(app)
    app.post("/api/rules", json={"domain": "ads.alpha.com", "kind": "exact", "action": "allow"}, headers=h)
    assert eng.decide("ads.alpha.com", "A", DAD).status == "allowed-rule"
    app.post(f"/api/devices/{DAD}/pause", json={"minutes": 5}, headers=h)
    assert eng.decide("doubleclick.net", "A", DAD).status == "client-paused"
    assert eng.decide("doubleclick.net", "A", KID).block


def test_group_without_adlists(stack):
    eng, db, app, _ = stack
    h = login(app)
    gid = db.scalar("SELECT id FROM groups WHERE name='Kids'")
    app.patch(f"/api/groups/{gid}", json={"use_gravity": False, "use_learned": False}, headers=h)
    assert not eng.decide("doubleclick.net", "A", KID).block
    app.patch(f"/api/groups/{gid}", json={"use_gravity": True, "use_learned": True}, headers=h)
    assert eng.decide("doubleclick.net", "A", KID).block


def test_ai_feedback(stack):
    eng, db, app, _ = stack
    h = login(app)
    app.post("/api/ai/reject", json={"domain": "adserver.brandnewads.xyz"}, headers=h)
    assert "adserver.brandnewads.xyz" not in eng.custom
    assert answer(ask("adserver.brandnewads.xyz")) == ["1.2.3.4"]


def test_local_dns(stack):
    eng, db, app, _ = stack
    h = login(app)
    assert app.post("/api/localdns", json={"name": "nas.home", "type": "A", "value": "192.168.1.20"},
                    headers=h).status_code == 200
    assert answer(ask("nas.home")) == ["192.168.1.20"]
    assert app.post("/api/localdns", json={"name": "x.home", "type": "A", "value": "nope"},
                    headers=h).status_code == 400


def test_all_get_endpoints(stack):
    eng, db, app, _ = stack
    login(app)
    db.flush()
    for p in ["/api/status", "/api/stats/summary?hours=24", "/api/stats/history?hours=1", "/api/stats/history?hours=168",
              "/api/stats/clients_history", "/api/stats/breakdown", "/api/stats/top", "/api/stats/learning",
              f"/api/stats/device/{KID}", "/api/queries?status=blocked", "/api/queries?after=1",
              "/api/ai/status", "/api/ai/learned", "/api/ai/suspects", "/api/ai/score?domain=ads.foo.com",
              "/api/rules", "/api/groups", "/api/clients", "/api/devices", "/api/services", "/api/controls",
              "/api/adlists", "/api/gravity/status", "/api/localdns", "/api/search?domain=doubleclick.net",
              "/api/settings", "/api/system", "/api/messages", "/api/audit", "/", "/static/app.js"]:
        r = app.get(p)
        assert r.status_code == 200, (p, r.data[:300])
    s = app.get("/api/search?domain=www.roblox.com").get_json()
    assert any(x["blocked"] for x in s["simulation"])


def test_settings_validation(stack):
    eng, db, app, _ = stack
    h = login(app)
    assert app.post("/api/settings", json={"auto_block_threshold": 20}, headers=h).status_code == 400
    assert app.post("/api/settings", json={"upstreams": "1.1.1.1, 9.9.9.9"}, headers=h).status_code == 200
    assert eng.cfg.dns.upstreams == ["1.1.1.1", "9.9.9.9"]
    app.post("/api/settings", json={"upstreams": ["127.0.0.1#55399"]}, headers=h)


def test_teleporter_roundtrip(stack):
    eng, db, app, _ = stack
    h = login(app)
    data = json.loads(app.get("/api/teleporter/export").data)
    n_rules = len(data["rules"])
    app.post("/api/rules", json={"domain": "temp.example.com", "action": "deny"}, headers=h)
    assert app.post("/api/teleporter/import", json=data, headers=h).status_code == 200
    assert db.scalar("SELECT COUNT(*) FROM rules") == n_rules


def test_password_change(stack):
    eng, db, app, _ = stack
    h = login(app)
    assert app.post("/api/settings/password", json={"current": "change-me", "new": "short"}, headers=h).status_code == 400
    assert app.post("/api/settings/password", json={"current": "change-me", "new": "S3cure-pass"}, headers=h).status_code == 200
    app.post("/api/auth/logout", headers=h)
    assert app.post("/api/auth/login", json={"password": "change-me"}).status_code == 401
    assert app.post("/api/auth/login", json={"password": "S3cure-pass"}).status_code == 200
    db.execute("DELETE FROM meta WHERE key='password_hash'")


# ---------------- firewall: app control, curfew, MAC blocking ----------------
def _hhmm(offset_min):
    t = time.localtime(time.time() + offset_min * 60)
    return f"{t.tm_hour:02d}:{t.tm_min:02d}"


def test_app_firewall_modes(stack):
    eng, db, app, _ = stack
    h = login(app)
    cid = db.scalar("SELECT id FROM clients WHERE ident=?", (KID,))
    assert app.post("/api/appfw/rule", json={"client_id": cid, "app": "discord", "mode": "block"}, headers=h).status_code == 200
    d = eng.decide("gateway.discord.gg", "A", KID)
    assert d.block and d.status == "blocked-app"
    assert not eng.decide("gateway.discord.gg", "A", DAD).block
    # curfew active now -> blocked; inactive window -> allowed
    app.post("/api/appfw/rule", json={"client_id": cid, "app": "youtube", "mode": "curfew"}, headers=h)
    app.post("/api/appfw/curfew", json={"client_id": cid, "start": _hhmm(-60), "end": _hhmm(60)}, headers=h)
    assert eng.decide("www.youtube.com", "A", KID).status == "blocked-curfew"
    app.post("/api/appfw/curfew", json={"client_id": cid, "start": _hhmm(120), "end": _hhmm(180)}, headers=h)
    assert not eng.decide("www.youtube.com", "A", KID).block
    # default column (all devices) is inherited
    app.post("/api/appfw/rule", json={"client_id": 0, "app": "tinder", "mode": "block"}, headers=h)
    assert eng.decide("api.gotinder.com", "A", DAD).status == "blocked-app"
    # bulk by category, then clear
    app.post("/api/appfw/rule", json={"client_id": cid, "category": "gaming", "mode": "block"}, headers=h)
    assert eng.decide("www.minecraft.net", "A", KID).status == "blocked-app"
    app.post("/api/appfw/rule", json={"client_id": cid, "category": "gaming", "mode": ""}, headers=h)
    assert eng.decide("www.minecraft.net", "A", KID).status != "blocked-app"
    assert app.post("/api/appfw/rule", json={"client_id": cid, "app": "nope", "mode": "block"}, headers=h).status_code == 400


def test_app_allow_overrides_service_block_but_not_internet_off(stack):
    eng, db, app, _ = stack
    h = login(app)
    cid = db.scalar("SELECT id FROM clients WHERE ident=?", (KID,))
    # Kids group has "No TikTok"; allow TikTok explicitly for this device
    assert eng.decide("www.tiktok.com", "A", KID).status == "blocked-service"
    app.post("/api/appfw/rule", json={"client_id": cid, "app": "tiktok", "mode": "allow"}, headers=h)
    assert eng.decide("www.tiktok.com", "A", KID).status == "allowed-app"
    app.post(f"/api/devices/{KID}/internet", json={"off": True}, headers=h)
    assert eng.decide("www.tiktok.com", "A", KID).status == "blocked-schedule"
    app.post(f"/api/devices/{KID}/internet", json={"off": False}, headers=h)
    app.post("/api/appfw/rule", json={"client_id": cid, "app": "tiktok", "mode": ""}, headers=h)


def test_mac_block_always_and_scheduled(stack):
    eng, db, app, _ = stack
    h = login(app)
    ip, mac = "192.168.1.77", "aa:bb:cc:00:11:22"
    db.upsert_devices([(ip, mac, int(time.time()), int(time.time()), 1)])
    eng.policy_changed()
    assert not eng.decide("www.wikipedia.org", "A", ip).block
    assert app.post("/api/macblocks", json={"mac": "AA-BB-CC-00-11-22", "name": "Guest phone"}, headers=h).status_code == 200
    d = eng.decide("www.wikipedia.org", "A", ip)
    assert d.block and d.status == "blocked-mac"
    eng.pause(60)                                   # ad-blocking pause must NOT lift a MAC block
    assert eng.decide("www.wikipedia.org", "A", ip).status == "blocked-mac"
    eng.pause(0)
    bid = db.scalar("SELECT id FROM mac_blocks WHERE mac=?", (mac,))
    app.patch(f"/api/macblocks/{bid}", json={"mac": mac, "scheduled": True, "start": _hhmm(120), "end": _hhmm(180)}, headers=h)
    assert not eng.decide("www.wikipedia.org", "A", ip).block          # outside the window
    app.patch(f"/api/macblocks/{bid}", json={"mac": mac, "scheduled": True, "start": _hhmm(-30), "end": _hhmm(30)}, headers=h)
    assert eng.decide("www.wikipedia.org", "A", ip).status == "blocked-mac"
    rows = app.get("/api/macblocks").get_json()
    assert rows[0]["active"] is True
    app.delete(f"/api/macblocks/{bid}", headers=h)
    assert not eng.decide("www.wikipedia.org", "A", ip).block
    assert app.post("/api/macblocks", json={"mac": "zz:11"}, headers=h).status_code == 400


def test_bypass_canary_nxdomain(stack):
    r = ask("use-application-dns.net")
    assert r.header.rcode == 3 and not r.rr                       # NXDOMAIN -> Firefox turns DoH off
    assert ask("mask.icloud.com").header.rcode == 3


def test_firewall_api_and_nft_render(stack):
    eng, db, app, _ = stack
    h = login(app)
    st = app.get("/api/firewall/status").get_json()
    assert st["mode"] == "dns" and "blocked_24h" in st
    assert app.post("/api/firewall/settings", json={"exempt_macs": "aa:bb:cc:dd:ee:ff"}, headers=h).status_code == 200
    assert app.post("/api/firewall/settings", json={"mode": "router"}, headers=h).status_code == 400
    assert app.get("/api/appfw").status_code == 200
    from piehole.firewall import render
    s = render(["AA:BB:CC:DD:EE:01"], ["11:22:33:44:55:66"], "192.168.1.2", ports=("eth0", "eth1"))
    assert "aa:bb:cc:dd:ee:01" in s and "ip daddr != 192.168.1.2 udp dport 53" in s and '"eth0", "eth1"' in s
    import shutil, subprocess
    if shutil.which("nft"):
        r = subprocess.run(["nft", "-c", "-f", "-"], input=s, text=True, capture_output=True)
        assert r.returncode == 0, r.stderr
