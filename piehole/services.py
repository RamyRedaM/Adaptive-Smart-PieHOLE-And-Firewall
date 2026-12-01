# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""App / service catalog used by the app firewall, parental controls and schedules.

Each app maps to the domains (and their subdomains) its client uses. Blocking an app blocks
DNS resolution of all of them, so the app cannot load content or log in.
"""
SERVICES = {
    # ---- video ----
    "youtube":     ("YouTube",       "video",  ["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be",
                                                 "youtube-nocookie.com", "youtubei.googleapis.com", "yt3.ggpht.com"]),
    "netflix":     ("Netflix",       "video",  ["netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"]),
    "primevideo":  ("Prime Video",   "video",  ["primevideo.com", "aiv-cdn.net", "aiv-delivery.net", "amazonvideo.com",
                                                 "media-amazon.com"]),
    "disneyplus":  ("Disney+",       "video",  ["disneyplus.com", "disney-plus.net", "bamgrid.com", "dssott.com"]),
    "shahid":      ("Shahid",        "video",  ["shahid.net", "shahid.mbc.net", "mbc.net"]),
    "osnplus":     ("OSN+",          "video",  ["osnplus.com", "osn.com"]),
    "twitch":      ("Twitch",        "video",  ["twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net"]),
    # ---- social ----
    "tiktok":      ("TikTok",        "social", ["tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com",
                                                 "byteoversea.com", "ibytedtos.com", "ibyteimg.com", "musical.ly",
                                                 "tiktokw.us", "ttwstatic.com"]),
    "instagram":   ("Instagram",     "social", ["instagram.com", "cdninstagram.com", "ig.me"]),
    "facebook":    ("Facebook",      "social", ["facebook.com", "fbcdn.net", "facebook.net", "fb.com", "fb.me",
                                                 "messenger.com", "fbsbx.com"]),
    "snapchat":    ("Snapchat",      "social", ["snapchat.com", "snap.com", "sc-cdn.net", "snapkit.com",
                                                 "sc-static.net", "snapads.com", "feelinsonice-hrd.appspot.com"]),
    "twitter":     ("X / Twitter",   "social", ["twitter.com", "x.com", "twimg.com", "t.co"]),
    "threads":     ("Threads",       "social", ["threads.net", "threads.com"]),
    "reddit":      ("Reddit",        "social", ["reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"]),
    "pinterest":   ("Pinterest",     "social", ["pinterest.com", "pinimg.com"]),
    # ---- chat ----
    "whatsapp":    ("WhatsApp",      "chat",   ["whatsapp.com", "whatsapp.net", "wa.me"]),
    "telegram":    ("Telegram",      "chat",   ["telegram.org", "t.me", "telegram.me", "telesco.pe"]),
    "discord":     ("Discord",       "chat",   ["discord.com", "discord.gg", "discordapp.com", "discordapp.net",
                                                 "discord.media", "discordcdn.com"]),
    # ---- music ----
    "spotify":     ("Spotify",       "music",  ["spotify.com", "scdn.co", "spotifycdn.com"]),
    "anghami":     ("Anghami",       "music",  ["anghami.com", "anghcdn.co"]),
    # ---- gaming ----
    "roblox":      ("Roblox",        "gaming", ["roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com"]),
    "fortnite":    ("Fortnite / Epic", "gaming", ["epicgames.com", "fortnite.com", "epicgames.dev",
                                                   "unrealengine.com", "epicgamescdn.com"]),
    "minecraft":   ("Minecraft",     "gaming", ["minecraft.net", "mojang.com", "minecraftservices.com"]),
    "pubg":        ("PUBG",          "gaming", ["pubg.com", "pubgmobile.com", "igamecj.com", "proximabeta.com"]),
    "freefire":    ("Free Fire",     "gaming", ["garena.com", "freefiremobile.com"]),
    "callofduty":  ("Call of Duty",  "gaming", ["callofduty.com", "activision.com", "demonware.net"]),
    "riot":        ("Valorant / LoL", "gaming", ["riotgames.com", "leagueoflegends.com", "playvalorant.com", "riotcdn.net"]),
    "supercell":   ("Clash / Brawl Stars", "gaming", ["supercell.com", "supercell.net", "clashofclans.com",
                                                       "brawlstars.com", "clashroyale.com"]),
    "steam":       ("Steam",         "gaming", ["steampowered.com", "steamcommunity.com", "steamstatic.com",
                                                 "steamcontent.com", "steamserver.net"]),
    "playstation": ("PlayStation",   "gaming", ["playstation.com", "playstation.net", "sonyentertainmentnetwork.com"]),
    "xbox":        ("Xbox Live",     "gaming", ["xbox.com", "xboxlive.com"]),
    # ---- AI ----
    "chatgpt":     ("ChatGPT",       "ai",     ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"]),
    # ---- dating ----
    "tinder":      ("Tinder",        "dating", ["tinder.com", "gotinder.com"]),
    "bumble":      ("Bumble",        "dating", ["bumble.com", "bumbleapp.com"]),
    # ---- filter bypass ----
    "vpn":         ("VPN apps",      "bypass", ["nordvpn.com", "nordvpn.net", "expressvpn.com", "protonvpn.com",
                                                 "proton.me", "surfshark.com", "windscribe.com", "hotspotshield.com",
                                                 "tunnelbear.com", "psiphon.ca", "hide.me", "urban-vpn.com"]),
    "doh":         ("Encrypted DNS (DoH)", "bypass", ["dns.google", "cloudflare-dns.com", "dns.quad9.net",
                                                       "doh.opendns.com", "dns.nextdns.io", "dns.adguard-dns.com",
                                                       "doh.cleanbrowsing.org", "dns.mullvad.net"]),
    "tor":         ("Tor",           "bypass", ["torproject.org"]),
}

CATEGORY_LABELS = {"video": "Video & streaming", "social": "Social media", "chat": "Messaging", "music": "Music",
                   "gaming": "Games", "ai": "AI assistants", "dating": "Dating", "bypass": "Filter bypass"}

SERVICE_SETS = {k: frozenset(v[2]) for k, v in SERVICES.items()}
DOMAIN_TO_APP = {d: k for k, v in SERVICES.items() for d in v[2]}

# Answering NXDOMAIN for these tells devices to switch off their own encrypted DNS:
#   use-application-dns.net -> Firefox disables DoH;  mask*.icloud.com -> iCloud Private Relay off
BYPASS_CANARIES = frozenset({"use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"})


def app_of(domain):
    """Return the app id owning `domain` (or a parent), else None."""
    d = domain
    while True:
        app = DOMAIN_TO_APP.get(d)
        if app:
            return app
        i = d.find(".")
        if i == -1:
            return None
        d = d[i + 1:]


def catalog():
    return [{"id": k, "name": v[0], "category": v[1], "category_label": CATEGORY_LABELS.get(v[1], v[1]),
             "domains": v[2]} for k, v in SERVICES.items()]
