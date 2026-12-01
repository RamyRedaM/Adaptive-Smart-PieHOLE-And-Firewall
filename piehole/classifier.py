# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""Ad/tracker domain classifier.

Score 0..99 built from five independent signals:
  1. Naive Bayes model on name tokens + character trigrams, trained on the
     gravity blocklist (ads) vs. the Tranco popular-sites list (not ads),
     and continuously corrected by your approve/reject clicks.
  2. Ad-tech keywords in the hostname (strong and weak).
  3. Sibling evidence: how many hosts of the same registered domain are already blocked.
  4. Random-looking labels (ad rotators / DGA style hosts).
  5. CNAME cloaking (handled in the resolver, scores 100 directly).
Popular / protected domains are never auto-blocked, only flagged for review.
"""
import logging
import math
import os
import pickle
import re
import threading
from collections import Counter

import tldextract

log = logging.getLogger("piehole.classifier")
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)  # offline, bundled PSL

SPLIT = re.compile(r"[.\-_0-9]+")

STRONG_TOKENS = {
    "ad", "ads", "adv", "advert", "adverts", "advertising", "advertiser", "adserver", "adservers",
    "adserving", "adservice", "adsrv", "adtech", "adx", "adnetwork", "adclick", "adimg", "adlog",
    "banner", "banners", "popunder", "popads", "doubleclick", "syndication", "tracking", "tracker",
    "trackers", "telemetry", "analytics", "pixel", "pixels", "beacon", "beacons", "clicktrack",
    "affiliate", "affiliates", "prebid", "rtb", "dsp", "ssp", "retarget", "retargeting", "mtrack",
    "adsystem", "adform", "adnxs", "pagead", "adtrack", "sponsored",
}
WEAK_TOKENS = {
    "metrics", "metric", "stats", "stat", "counter", "collect", "collector", "log", "logs",
    "logging", "events", "event", "insights", "measure", "tag", "tags", "click", "clicks",
    "promo", "promos", "sdk", "track", "trk", "cnt", "imp", "impression", "impressions",
    "partner", "partners", "survey", "push", "notify", "notification", "crash", "report",
}
STRONG_SUBSTR = (
    "adserv", "adsrv", "doubleclick", "adsystem", "adnxs", "advert", "popunder", "syndication",
    "tracking", "telemetry", "analytics", "pagead", "adtrack", "clicktrack", "prebid", "taboola",
    "outbrain", "criteo", "pubmatic", "rubiconproject", "openx", "smartadserver", "moatads",
    "scorecardresearch", "quantserve", "hotjar", "mixpanel", "appsflyer", "adjust.io", "branch.io",
    "onesignal", "amplitude", "segment.", "newrelic", "nr-data", "bugsnag", "sentry",
)
BUILTIN_PROTECTED = {
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com",
    "googlevideo.com", "ytimg.com", "gmail.com", "apple.com", "icloud.com", "mzstatic.com",
    "apple-dns.net", "microsoft.com", "windows.com", "windowsupdate.com", "live.com", "office.com",
    "office.net", "microsoftonline.com", "msftconnecttest.com", "azure.com", "azureedge.net",
    "amazon.com", "amazonaws.com", "cloudflare.com", "cloudflare-dns.com", "akamai.net",
    "akamaihd.net", "akamaized.net", "akamaiedge.net", "edgekey.net", "fastly.net",
    "cloudfront.net", "facebook.com", "fbcdn.net", "whatsapp.net", "whatsapp.com", "instagram.com",
    "netflix.com", "nflxvideo.net", "spotify.com", "github.com", "githubusercontent.com",
    "raspberrypi.com", "raspberrypi.org", "debian.org", "ubuntu.com", "pypi.org", "wikipedia.org",
    "paypal.com", "zoom.us", "teams.microsoft.com", "slack.com", "linkedin.com", "anthropic.com",
    "claude.ai", "openai.com", "ntp.org", "letsencrypt.org", "digicert.com",
}
BENIGN_PREFIXES = ("www", "api", "cdn", "static", "img", "images", "m", "app", "mail", "login",
                   "media", "assets", "auth", "accounts", "help", "support", "docs", "shop", "news")


def split_domain(domain):
    ext = _EXTRACT(domain)
    reg = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else domain
    host = domain[: -len(ext.suffix) - 1] if ext.suffix and domain.endswith("." + ext.suffix) else domain
    return host, ext.subdomain, reg, ext.suffix


def features(domain):
    host, _sub, _reg, suffix = split_domain(domain)
    feats = []
    for label in host.split("."):
        for tok in SPLIT.split(label):
            if tok:
                feats.append("t:" + tok)
        p = f"^{label}$"
        feats.extend("g:" + p[i:i + 3] for i in range(len(p) - 2))
    if suffix:
        feats.append("s:" + suffix)
    return feats


def shannon(s):
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


class NaiveBayes:
    def __init__(self):
        self.pos, self.neg = Counter(), Counter()
        self.npos = self.nneg = 0
        self.vocab = 1

    def add(self, domain, is_ad, weight=1):
        f = features(domain)
        tgt = self.pos if is_ad else self.neg
        for x in f:
            tgt[x] += weight
        if is_ad:
            self.npos += len(f) * weight
        else:
            self.nneg += len(f) * weight

    def finalize(self):
        self.vocab = max(1, len(self.pos.keys() | self.neg.keys()))

    def prob(self, domain, k=1.6):
        if not self.npos or not self.nneg:
            return 0.5
        dp, dn = self.npos + self.vocab, self.nneg + self.vocab
        llr, n = 0.0, 0
        for f in features(domain):
            a, b = self.pos.get(f, 0), self.neg.get(f, 0)
            if a == 0 and b == 0:
                continue
            llr += math.log((a + 1) / dp) - math.log((b + 1) / dn)
            n += 1
        if n == 0:
            return 0.5
        z = k * llr / math.sqrt(n)  # sqrt damping keeps NB from being over-confident
        z = max(-30.0, min(30.0, z))
        return 1.0 / (1.0 + math.exp(-z))


class Classifier:
    def __init__(self, cfg, data_dir):
        self.cfg = cfg.learning
        self.path = os.path.join(data_dir, "model.pkl")
        self.nb = NaiveBayes()
        self.trained = False
        self.siblings = Counter()
        self.protected = set(BUILTIN_PROTECTED) | {d.lower() for d in self.cfg.extra_protected}
        self.lock = threading.RLock()

    # ---------- training ----------
    def train(self, gravity, benign, feedback=(), allows=()):
        nb, sib = NaiveBayes(), Counter()
        gravity = list(gravity)
        for d in gravity:
            nb.add(d, True)
            sib[split_domain(d)[2]] += 1
        benign_set = set()
        for i, d in enumerate(benign):
            if d in benign_set:
                continue
            benign_set.add(d)
            nb.add(d, False)
            nb.add(f"{BENIGN_PREFIXES[i % len(BENIGN_PREFIXES)]}.{d}", False)  # balance subdomain shape
        for d in allows:
            nb.add(d, False, weight=5)
        for d, label in feedback:
            nb.add(d, bool(label), weight=5)
        nb.finalize()
        top = {split_domain(d)[2] for d in list(benign)[: self.cfg.protect_top_n]}
        with self.lock:
            self.nb, self.siblings, self.trained = nb, sib, bool(benign_set)
            self.protected = set(BUILTIN_PROTECTED) | {x.lower() for x in self.cfg.extra_protected} | top
        log.info("model trained: %d ad examples, %d benign, vocab=%d", len(gravity), len(benign_set), nb.vocab)
        self.save()

    def feedback(self, domain, is_ad):
        with self.lock:
            self.nb.add(domain, is_ad, weight=5)

    def save(self):
        try:
            with self.lock, open(self.path + ".tmp", "wb") as fh:
                pickle.dump((self.nb, self.siblings, self.trained, self.protected), fh)
            os.replace(self.path + ".tmp", self.path)
        except OSError as e:
            log.warning("model save failed: %s", e)

    def load(self):
        if not os.path.exists(self.path):
            return False
        try:
            with open(self.path, "rb") as fh:
                self.nb, self.siblings, self.trained, self.protected = pickle.load(fh)
            log.info("model loaded (vocab=%d)", self.nb.vocab)
            return True
        except Exception as e:
            log.warning("model load failed: %s", e)
            return False

    # ---------- scoring ----------
    def is_protected(self, domain):
        return split_domain(domain)[2] in self.protected

    def score(self, domain):
        """Return (score 0..99, reasons list, protected bool)."""
        host, sub, reg, _ = split_domain(domain)
        reasons, s = [], 0.0
        with self.lock:
            if self.trained:
                p = self.nb.prob(domain)
                s += 60 * p
                reasons.append(f"ml={p:.2f}")
            n_sib = self.siblings.get(reg, 0)
            protected = reg in self.protected

        tokens = {t for t in SPLIT.split(host) if t}
        strong = tokens & STRONG_TOKENS or {x for x in STRONG_SUBSTR if x in domain}
        if strong:
            s += 30
            reasons.append("kw:" + ",".join(sorted(strong))[:40])
        weak = tokens & WEAK_TOKENS
        if weak:
            s += min(15, 8 * len(weak))
            reasons.append("weak:" + ",".join(sorted(weak))[:40])
        if not protected and sub:
            if n_sib >= 10:
                s += 20
                reasons.append(f"siblings={n_sib}")
            elif n_sib >= 3:
                s += 10
                reasons.append(f"siblings={n_sib}")
        longest = max(host.split("."), key=len)
        if len(longest) >= 12 and shannon(longest) >= 3.5 and any(c.isdigit() for c in longest):
            s += 8
            reasons.append("random-label")
        if protected:
            reasons.append("protected")
        return min(99, round(s)), reasons, protected
