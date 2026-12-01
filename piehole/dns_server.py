# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""DNS front end (UDP + TCP) with caching, upstream failover and CNAME inspection."""
import logging
import threading
import time
from collections import OrderedDict

from dnslib import AAAA, CNAME, QTYPE, RCODE, RR, A, DNSRecord
from dnslib.server import BaseResolver, DNSServer

log = logging.getLogger("piehole.dns")


class QuietLogger:
    def __getattr__(self, _name):
        return lambda *a, **k: None


class Cache:
    def __init__(self, size, max_ttl):
        self.size, self.max_ttl = size, max_ttl
        self.data = OrderedDict()
        self.lock = threading.Lock()

    def get(self, key):
        with self.lock:
            item = self.data.get(key)
            if not item:
                return None
            expires, packed = item
            if expires <= time.time():
                del self.data[key]
                return None
            self.data.move_to_end(key)
        rec = DNSRecord.parse(packed)
        left = max(1, int(expires - time.time()))
        for rr in rec.rr + rec.auth + rec.ar:
            rr.ttl = min(rr.ttl, left)
        return rec

    def put(self, key, rec):
        if rec.header.rcode not in (RCODE.NOERROR, RCODE.NXDOMAIN) or rec.header.tc:
            return
        ttls = [rr.ttl for rr in rec.rr] or [60 if rec.header.rcode == RCODE.NXDOMAIN else 30]
        ttl = max(0, min(min(ttls), self.max_ttl))
        if ttl == 0:
            return
        with self.lock:
            self.data[key] = (time.time() + ttl, rec.pack())
            self.data.move_to_end(key)
            while len(self.data) > self.size:
                self.data.popitem(last=False)

    def clear(self):
        with self.lock:
            self.data.clear()


class SmartResolver(BaseResolver):
    def __init__(self, cfg, engine, db):
        self.cfg, self.engine, self.db = cfg.dns, engine, db
        self.cache = Cache(self.cfg.cache_size, self.cfg.max_cache_ttl)
        self.upstream_ms, self.upstream_fail = {}, {}
        engine.listeners.append(lambda ev, d: self.cache.clear() if ev == "list" else None)

    def blocked_reply(self, request, status=""):
        reply = request.reply()
        qtype = QTYPE[request.q.qtype]
        if self.cfg.block_mode == "nxdomain" or status == "blocked-bypass":
            reply.header.rcode = RCODE.NXDOMAIN
        elif qtype == "A":
            reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=self.cfg.blocked_ttl))
        elif qtype == "AAAA":
            reply.add_answer(RR(request.q.qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=self.cfg.blocked_ttl))
        return reply  # other types: NODATA

    def forward(self, request, tcp):
        """Returns (reply, upstream_used)."""
        last = None
        for up in self.cfg.upstreams:
            host, _, port = up.partition("#")
            try:
                t0 = time.perf_counter()
                raw = request.send(host, int(port or 53), tcp=tcp, timeout=self.cfg.upstream_timeout)
                self.upstream_ms[up] = 0.8 * self.upstream_ms.get(up, 0) + 0.2 * (time.perf_counter() - t0) * 1000
                return DNSRecord.parse(raw), up
            except Exception as e:
                last = e
                self.upstream_fail[up] = self.upstream_fail.get(up, 0) + 1
        log.warning("all upstreams failed: %s", last)
        reply = request.reply()
        reply.header.rcode = RCODE.SERVFAIL
        return reply, "servfail"

    def local_reply(self, request, qname, records, tcp):
        reply = request.reply()
        qt = QTYPE[request.q.qtype]
        for rtype, value in records:
            if rtype == "CNAME":
                reply.add_answer(RR(request.q.qname, QTYPE.CNAME, rdata=CNAME(value.rstrip(".") + "."), ttl=300))
                sub = DNSRecord.question(value.rstrip("."), qt)
                ans, _ = self.forward(sub, tcp)
                for rr in ans.rr:
                    reply.add_answer(rr)
                return reply
            if rtype == qt == "A":
                reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A(value), ttl=300))
            elif rtype == qt == "AAAA":
                reply.add_answer(RR(request.q.qname, QTYPE.AAAA, rdata=AAAA(value), ttl=300))
        return reply

    def resolve(self, request, handler):
        t0 = time.perf_counter()
        qname = str(request.q.qname).rstrip(".").lower()
        qtype = QTYPE.get(request.q.qtype, str(request.q.qtype))
        client = handler.client_address[0]
        tcp = getattr(handler, "protocol", "udp") == "tcp"
        eng = self.engine
        eng.stats["queries"] += 1
        eng.track(client)
        ms = lambda: (time.perf_counter() - t0) * 1000

        local = eng.local.get(qname)
        if local:
            self.db.log_query(client, qname, qtype, "localdns", "", ms(), "local")
            return self.local_reply(request, qname, local, tcp)

        d = eng.decide(qname, qtype, client)
        if d.block:
            eng.stats["blocked"] += 1
            eng.emit("blocked", qname)
            self.db.log_query(client, qname, qtype, d.status, d.reason, ms(), "blocked")
            return self.blocked_reply(request, d.status)

        key = (qname, request.q.qtype)
        reply = self.cache.get(key)
        if reply is not None:
            reply.header.id = request.header.id
            eng.stats["cache_hits"] += 1
            self.db.log_query(client, qname, qtype, d.status, d.reason, ms(), "cache", 1)
            return reply
        reply, up = self.forward(request, tcp)
        if d.status not in ("paused", "client-paused", "allowed-rule", "allowed-app", "local"):
            targets = [str(rr.rdata).rstrip(".").lower() for rr in reply.rr if rr.rtype == QTYPE.CNAME]
            hit = eng.cname_hit(qname, targets, client) if targets else None
            if hit:
                eng.stats["blocked"] += 1
                eng.emit("blocked", qname)
                self.db.log_query(client, qname, qtype, "blocked-cname", hit, ms(), "blocked")
                return self.blocked_reply(request)
        self.cache.put(key, reply)
        self.db.log_query(client, qname, qtype, d.status, d.reason, ms(), up)
        return reply


class DNSFrontEnd:
    def __init__(self, cfg, engine, db):
        self.resolver = SmartResolver(cfg, engine, db)
        addr, port = cfg.dns.listen_address, cfg.dns.listen_port
        self.servers = [
            DNSServer(self.resolver, port=port, address=addr, logger=QuietLogger()),
            DNSServer(self.resolver, port=port, address=addr, logger=QuietLogger(), tcp=True),
        ]

    def start(self):
        for s in self.servers:
            s.start_thread()
        log.info("DNS listening on %s:%s (udp+tcp)", self.servers[0].server.server_address[0],
                 self.servers[0].server.server_address[1])

    def stop(self):
        for s in self.servers:
            s.stop()
