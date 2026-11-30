"""One-click service catalog for parental / productivity controls."""
SERVICES = {
    "youtube":     ("YouTube",      "video",  ["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be",
                                                "youtube-nocookie.com", "youtubei.googleapis.com", "yt3.ggpht.com"]),
    "tiktok":      ("TikTok",       "social", ["tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com",
                                                "byteoversea.com", "ibytedtos.com", "ibyteimg.com", "musical.ly",
                                                "tiktokw.us", "ttwstatic.com"]),
    "instagram":   ("Instagram",    "social", ["instagram.com", "cdninstagram.com", "ig.me"]),
    "facebook":    ("Facebook",     "social", ["facebook.com", "fbcdn.net", "facebook.net", "fb.com", "fb.me",
                                                "messenger.com", "fbsbx.com"]),
    "snapchat":    ("Snapchat",     "social", ["snapchat.com", "snap.com", "sc-cdn.net", "snapkit.com",
                                                "sc-static.net", "snapads.com", "feelinsonice-hrd.appspot.com"]),
    "twitter":     ("X / Twitter",  "social", ["twitter.com", "x.com", "twimg.com", "t.co"]),
    "reddit":      ("Reddit",       "social", ["reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"]),
    "pinterest":   ("Pinterest",    "social", ["pinterest.com", "pinimg.com"]),
    "whatsapp":    ("WhatsApp",     "chat",   ["whatsapp.com", "whatsapp.net", "wa.me"]),
    "telegram":    ("Telegram",     "chat",   ["telegram.org", "t.me", "telegram.me", "telesco.pe"]),
    "discord":     ("Discord",      "chat",   ["discord.com", "discord.gg", "discordapp.com", "discordapp.net",
                                                "discord.media", "discordcdn.com"]),
    "netflix":     ("Netflix",      "video",  ["netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com",
                                                "nflxso.net"]),
    "twitch":      ("Twitch",       "video",  ["twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net"]),
    "spotify":     ("Spotify",      "music",  ["spotify.com", "scdn.co", "spotifycdn.com"]),
    "roblox":      ("Roblox",       "gaming", ["roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com"]),
    "fortnite":    ("Fortnite / Epic", "gaming", ["epicgames.com", "fortnite.com", "epicgames.dev",
                                                   "unrealengine.com", "epicgamescdn.com"]),
    "minecraft":   ("Minecraft",    "gaming", ["minecraft.net", "mojang.com", "minecraftservices.com"]),
    "steam":       ("Steam",        "gaming", ["steampowered.com", "steamcommunity.com", "steamstatic.com",
                                                "steamcontent.com", "steamserver.net"]),
    "pubg":        ("PUBG",         "gaming", ["pubg.com", "pubgmobile.com", "igamecj.com", "proximabeta.com"]),
    "playstation": ("PlayStation",  "gaming", ["playstation.com", "playstation.net", "sonyentertainmentnetwork.com"]),
    "xbox":        ("Xbox Live",    "gaming", ["xbox.com", "xboxlive.com"]),
}

SERVICE_SETS = {k: frozenset(v[2]) for k, v in SERVICES.items()}


def catalog():
    return [{"id": k, "name": v[0], "category": v[1], "domains": v[2]} for k, v in SERVICES.items()]
