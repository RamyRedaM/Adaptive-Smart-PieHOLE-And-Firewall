# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""Blocklist ("gravity") download, parsing and fast suffix matching."""
import io
import logging
import os
import re
import urllib.request
import zipfile

log = logging.getLogger("piehole.gravity")

UA = {"User-Agent": "SmartPieHOLE/1.0 (+raspberry-pi-5)"}
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$")
SKIP = {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
        "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters",
        "ip6-allhosts", "0.0.0.0"}
SINK_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1", "0", "127.0.1.1"}


def parse_line(line):
    """Return a domain from one blocklist line, or None. Handles hosts, plain, *.wildcard, ||adblock^."""
    line = line.strip()
    if not line or line[0] in "#!;[@":
        return None
    line = line.split("#", 1)[0].strip()
    if line.startswith("||"):
        body = line[2:]
        end = body.find("^")
        if end == -1 or body[end + 1:] not in ("", "$important"):
            return None  # rules with options/paths are not pure DNS rules
        cand = body[:end]
    else:
        parts = line.split()
        if len(parts) >= 2 and parts[0] in SINK_IPS:
            cand = parts[1]
        elif len(parts) == 1:
            cand = parts[0]
        else:
            return None
    cand = cand.lower().rstrip(".")
    if cand.startswith("*."):
        cand = cand[2:]
    if cand in SKIP or not DOMAIN_RE.match(cand):
        return None
    return cand


def parse_text(text):
    out = set()
    for line in text.splitlines():
        d = parse_line(line)
        if d:
            out.add(d)
    return out


def suffix_match(domain, domains):
    """Return the entry of `domains` that matches `domain` or one of its parents."""
    if domain in domains:
        return domain
    i = domain.find(".")
    while i != -1:
        parent = domain[i + 1:]
        if "." not in parent:
            break  # never match a bare TLD
        if parent in domains:
            return parent
        i = domain.find(".", i + 1)
    return None


def fetch(url, timeout=60):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def download_gravity(sources):
    total, ok = set(), 0
    for url in sources:
        try:
            doms = parse_text(fetch(url).decode("utf-8", "replace"))
            total |= doms
            ok += 1
            log.info("gravity: %s -> %d domains", url, len(doms))
        except Exception as e:  # keep going on a broken source
            log.warning("gravity: failed %s (%s)", url, e)
    return total, ok


def download_benign(url, count):
    """Popular (non-ad) domains from the Tranco top list, used as negative training data."""
    raw = fetch(url, timeout=120)
    if url.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            raw = z.read(z.namelist()[0])
    out = []
    for line in raw.decode("utf-8", "replace").splitlines():
        parts = line.strip().split(",")
        dom = parts[-1].lower() if parts else ""
        if DOMAIN_RE.match(dom):
            out.append(dom)
        if len(out) >= count:
            break
    return out


def save_list(path, domains):
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        fh.write("\n".join(sorted(domains)))
    os.replace(tmp, path)


def load_list(path):
    if not os.path.exists(path):
        return []
    with open(path) as fh:
        return [l.strip() for l in fh if l.strip()]
