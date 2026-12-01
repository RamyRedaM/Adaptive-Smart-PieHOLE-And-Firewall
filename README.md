# Adaptive Smart PieHOLE with Full Admin Control

**A self-learning, network-wide DNS ad blocker and parental firewall for the Raspberry Pi 5 (8 GB), with a full web admin console.**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
![Platform: Raspberry Pi 5](https://img.shields.io/badge/Platform-Raspberry%20Pi%205-c51a4a)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab)

It starts from the well-known public ad/tracker blocklists, then **discovers new ad domains on its own**
as your devices query them, adds them to the block list automatically, and learns from every correction
you make. On top of that, the admin console lets you control the whole network **per device**: block a site
for one child only, pause blocking for one TV, schedule bedtime, or switch a device's internet off.
The built-in **firewall** decides which apps may run on which device, blocks chosen apps after a curfew
(e.g. 22:00, adjustable per device), and cuts specific **MAC addresses** off the internet, always or on a schedule.

![Dashboard](docs/screenshots/03-dashboard.png)

> Screenshots in this guide were taken from the real application running with **demo data**
> (example devices and 24 hours of simulated traffic).

---

## Contents

- [What makes it "smart"](#what-makes-it-smart)
- [Features vs. Pi-hole](#features-vs-pi-hole)
- [Step 1: Get the parts](#step-1-get-the-parts)
- [Step 2: Wire the front panel (optional)](#step-2-wire-the-front-panel-optional)
- [Step 3: Flash Raspberry Pi OS](#step-3-flash-raspberry-pi-os)
- [Step 4: Install Smart PieHOLE](#step-4-install-smart-piehole)
- [Step 5: Give the Pi a fixed IP address](#step-5-give-the-pi-a-fixed-ip-address)
- [Step 6: Point your router at the Pi](#step-6-point-your-router-at-the-pi)
- [Step 7: Log in to the admin console](#step-7-log-in-to-the-admin-console)
- [Step 8: Read the dashboard](#step-8-read-the-dashboard)
- [Step 9: Name your devices and put them in groups](#step-9-name-your-devices-and-put-them-in-groups)
- [Step 10: Block a site for one device only](#step-10-block-a-site-for-one-device-only)
- [Step 11: Parental controls: services and schedules](#step-11-parental-controls-services-and-schedules)
- [Step 12: Firewall: app control per device and MAC blocking](#step-12-firewall-app-control-per-device-and-mac-blocking)
- [Step 13: Review what the AI learned](#step-13-review-what-the-ai-learned)
- [Step 14: Allow and deny rules](#step-14-allow-and-deny-rules)
- [Step 15: Manage adlists](#step-15-manage-adlists)
- [Step 16: Search and simulate](#step-16-search-and-simulate)
- [Step 17: Query log](#step-17-query-log)
- [Step 18: Local DNS, settings, password](#step-18-local-dns-settings-password)
- [Step 19: System health, audit log, backup](#step-19-system-health-audit-log-backup)
- [Front panel behaviour](#front-panel-behaviour)
- [Configuration file](#configuration-file)
- [REST API](#rest-api)
- [Troubleshooting](#troubleshooting)
- [Project layout and tests](#project-layout-and-tests)

---

## What makes it "smart"

Every DNS query from your network goes through this pipeline (first match wins):

```
query from device D
  0. FIREWALL (ignores any pause):
       D's MAC is blocked (always or in its time window) ... BLOCK
       Firefox-DoH / iCloud-Relay canary ................... NXDOMAIN (switches their bypass off)
       app set to Block for D, or Curfew inside D's window . BLOCK
  1. D paused / blocking disabled for D ............ allow
  2. allow rules (D, D's groups, everyone) .......... allow
  3. deny rules  (D, D's groups, everyone) .......... BLOCK
  4. active service block or schedule for D ......... BLOCK
  5. adlists assigned to D's groups ................. BLOCK
  6. AI auto-learned list ........................... BLOCK
  7. AI scores the unknown domain (0..99)
        >= 85 and not a protected site .... BLOCK + add to list automatically
        >= 60 ............................. allow, flag as "suspect" for review
  8. forward upstream, inspect the answer:
        CNAME chain points to a blocked tracker ... BLOCK + add (CNAME cloaking)
```

The AI score combines five signals:

| Signal | Weight | Catches |
|---|---|---|
| Naive Bayes model on name tokens + character 3-grams, trained on known ad domains vs. the 100k most popular sites | up to 60 | new ad servers whose names *look like* ad infrastructure |
| Ad-tech keywords (`ads`, `adserver`, `pixel`, `telemetry`, `prebid`...) | +30 strong, +8..15 weak | obvious naming |
| Sibling evidence: other hosts of the same company already blocked | +10 / +20 | new subdomains of known ad companies |
| Random-looking labels | +8 | rotating ad hosts |
| CNAME cloaking | 100 | "first-party" trackers hiding behind your shop's domain |

**Safety rails:** the top 10,000 sites, a built-in list (Google, Apple, Microsoft, CDNs, banks...) and your own
`extra_protected` list (e&, du, UAE Pass...) are never auto-blocked, only flagged. Max 200 auto-learned domains
per hour. One click undoes a mistake **and retrains the model**. Lists are refreshed and the model retrained every night.

## Features vs. Pi-hole

Everything the [official Pi-hole web interface](https://github.com/pi-hole/web) offers (dashboard, query log,
groups, clients, domains, adlists, network table, search, local DNS, settings, backup, system), plus:

| Smart PieHOLE extra | |
|---|---|
| Adaptive AI blocking | learns new ad domains automatically, review queue, score tester |
| CNAME-cloak detection | blocks trackers disguised as first-party subdomains |
| One-click per-device actions | Block site / Pause / **Internet off** from any screen |
| Service catalog | 21 services: YouTube, TikTok, Instagram, Snapchat, Roblox, Fortnite, PUBG, Discord, Netflix... |
| Schedules | Bedtime, homework, weekdays-only gaming; overnight windows supported |
| **App firewall** | device × app grid: Allow / Block / Curfew for 37 apps, per-device curfew time (default 22:00-06:00) |
| **MAC blocking** | cut any MAC off the internet, always or on a schedule; layer-2 drop in Bridge mode |
| **Bypass protection** | Bridge mode forces DNS through the Pi and blocks DoH/DoT; canaries turn off Firefox DoH and iCloud Private Relay |
| Per-group AI switch | e.g. AI on for Kids, off for the Work laptop |
| Search & simulate | shows the exact verdict for **every device** |
| Pi 5 health | CPU temperature, fan rpm, memory, disk |
| Audit log | who changed what, failed logins |
| Front panel | OLED status screen, 3 LEDs, push button |

---

## Step 1: Get the parts

| Qty | Part | Note |
|---|---|---|
| 1 | Raspberry Pi 5, 8 GB | |
| 1 | Official 27 W USB-C power supply | 5.1 V / 5 A |
| 1 | Raspberry Pi Active Cooler | |
| 1 | 32 GB+ A2 microSD | or M.2 HAT+ with an NVMe SSD |
| 1 | Cat6 Ethernet cable | use wired, not Wi-Fi, for a DNS server |
| 1 | USB 3 Gigabit Ethernet adapter (RTL8153 or AX88179 chip) + 1 more Cat6 cable | only for **Bridge mode** (real in-line firewall), see Step 12 |
| 1 | SSD1306 0.96" OLED, I2C | optional |
| 3 | LEDs: green, red, blue + 3x 330 Ω resistors | optional |
| 1 | 12 mm tactile push button | optional |
| 1 | breadboard or perfboard + jumper wires | optional |

The front panel is optional. Without it, everything works headless from the web console.

## Step 2: Wire the front panel (optional)

![Wiring schematic](docs/schematic.png)

| Part | Part pin | Pi header pin | Signal |
|---|---|---|---|
| OLED | VCC | **1** | 3V3 (never 5 V) |
| OLED | SDA | **3** | GPIO2 / SDA1 |
| OLED | SCL | **5** | GPIO3 / SCL1 |
| OLED | GND | **9** | GND |
| LED1 green "OK" | anode via 330 Ω | **11** | GPIO17 |
| LED2 red "BLOCK" | anode via 330 Ω | **13** | GPIO27 |
| LED3 blue "LEARN" | anode via 330 Ω | **15** | GPIO22 |
| LED1-3 | cathodes (short leg) | **14** | GND |
| Button | leg A | **16** | GPIO23 (internal pull-up) |
| Button | leg B | **20** | GND |

LED current is about (3.3 V - 2.0 V) / 330 Ω ≈ 4 mA per pin, well within the Pi 5 GPIO limits.
A vector version of the schematic is in [`docs/schematic.svg`](docs/schematic.svg).

## Step 3: Flash Raspberry Pi OS

1. Download **Raspberry Pi Imager** from raspberrypi.com.
2. Choose **Raspberry Pi 5** → **Raspberry Pi OS Lite (64-bit)** → your microSD card.
3. In the settings (gear icon): set a hostname (e.g. `piehole`), a user and password, and **enable SSH**.
4. Write the card, insert it in the Pi, connect Ethernet to your router, then power on.
5. From your computer: `ssh <user>@piehole.local`

## Step 4: Install Smart PieHOLE

```bash
sudo apt update && sudo apt install -y git
git clone https://github.com/RamyRedaM/Adaptive-Smart-PieHOLE-with-Full-Admin-control.git
cd Adaptive-Smart-PieHOLE-with-Full-Admin-control
chmod +x install.sh
sudo ./install.sh
```

The installer:
- installs the system packages and enables I2C for the OLED
- frees port 53 if another DNS server is running
- creates a locked-down `piehole` service user
- builds a Python virtual environment in `/opt/smart-piehole`
- writes `/etc/smart-piehole/piehole.toml` with a **random admin password** (printed at the end, write it down)
- installs and starts the `smart-piehole` systemd service

On first start it downloads the blocklists and trains the AI model (1 to 3 minutes). Check it:

```bash
journalctl -u smart-piehole -f        # live log, look for "LEARNED" lines later
dig @127.0.0.1 doubleclick.net +short # should print 0.0.0.0
```

## Step 5: Give the Pi a fixed IP address

Example for `192.168.1.2` with the router at `192.168.1.1` (adjust to your network):

```bash
sudo nmcli con mod "Wired connection 1" ipv4.method manual \
     ipv4.addresses 192.168.1.2/24 ipv4.gateway 192.168.1.1 ipv4.dns 1.1.1.1
sudo nmcli con up "Wired connection 1"
```

The Pi itself uses 1.1.1.1 so it can always download its lists, even while the service restarts.
Alternatively, reserve the address for the Pi's MAC in your router's DHCP settings.

## Step 6: Point your router at the Pi

In your router's **LAN / DHCP** settings:

1. **Primary DNS = 192.168.1.2** (the Pi).
2. Leave the secondary DNS **empty**, otherwise devices bypass the blocker.
3. Save, then reconnect devices (or toggle Wi-Fi) so they pick up the new DNS.

> **Important for per-device control:** the router must hand the Pi's address to devices via DHCP.
> If the router instead answers DNS itself and forwards to the Pi, every query appears to come from the
> router and the Pi cannot tell devices apart.
> Also turn off "Secure DNS / DNS over HTTPS" in browsers, or they skip the Pi.

## Step 7: Log in to the admin console

Open **http://192.168.1.2:8080** and log in as `admin` with the password from Step 4.

![Login](docs/screenshots/02-login.png)

Security built in: sessions expire after 12 hours, 5 wrong attempts lock login for a minute, the password is
stored hashed, every change is recorded in the audit log, and forged cross-site requests are rejected.
A red banner reminds you to change the password if the default is still in use.

The console works on phones too, and has a light theme (◐ button):

| Mobile | Light theme |
|---|---|
| ![Mobile](docs/screenshots/05-mobile.png) | ![Light theme](docs/screenshots/04-dashboard-light.png) |

## Step 8: Read the dashboard

![Dashboard](docs/screenshots/03-dashboard.png)

- **8 KPI tiles:** total queries, blocked (split AI vs rules), percent blocked + cache hit rate, AI-learned
  domains + suspects to review, domains on adlists, active clients, active controls, service uptime.
- **Range selector:** 1 h, 24 h, 7 d, 30 d.
- **Queries over time:** allowed vs. blocked by adlist vs. blocked by AI vs. blocked by rules/parental controls.
- **Live AI feed:** the newest domains the AI blocked, with score and evidence.
- **Client activity, AI learning (30 days), why queries were blocked, query types, upstream servers** (with latency).
- **Top permitted / blocked domains and top clients**, each with one-click **Block** / **Allow**.

The top bar is always available: **Blocking ON/OFF** (disable for 10 s, 30 s, 5 min, 1 h or indefinitely),
**AI learning ON/OFF**, CPU temperature, theme and logout.

![Disable blocking](docs/screenshots/25-disable-blocking.png)

## Step 9: Name your devices and put them in groups

**Network devices** lists every device that used the Pi, with IP, MAC (randomized "private" MACs are
flagged), hostname, 24 h usage and state.

![Network devices](docs/screenshots/06-network.png)

1. Go to **Groups** and create your groups, e.g. *Kids*, *IoT*, *Work*. Each group has its own switches:
   *Use adlists* and *Use AI blocking* (e.g. AI off for the work laptop).

   ![Groups](docs/screenshots/17-groups.png)

2. Back on **Network devices**, click **Configure** on a device, give it a friendly name and tick its groups.

   ![Configure a device](docs/screenshots/07-configure-device.png)

   Devices are identified by MAC address, so the identity survives IP changes. For phones that use a private
   Wi-Fi address, keep the setting "fixed per network" (the default on iOS and Android) so the MAC stays stable.

3. The **Clients** page shows all configured devices, lets you add one by IP or MAC, edit groups,
   switch blocking off for a device, or pause it for a set time.

   ![Clients](docs/screenshots/18-clients.png)

## Step 10: Block a site for one device only

On **Network devices** (or the query log, a device page, the dashboard) click **Block site**,
type the domain and keep **Applies to: One device**:

![Block a site for one device](docs/screenshots/08-block-site-for-device.png)

Other per-device buttons:
- **Pause:** turn ad blocking off for that device only (5 min to 24 h).
- **Internet off:** block everything for that device until you switch it back on.
- **Block MAC:** add the device's MAC to the firewall (always or scheduled), see Step 12.

Click a device name to open its **details page**: activity chart, top domains, top blocked, and the rules and
schedules that apply only to it. Every row has *Block for this device* / *Allow for this device*.

![Device details](docs/screenshots/09-device-details.png)

## Step 11: Parental controls: services and schedules

**Services & schedules** blocks whole services (all their domains and CDNs) for everyone, a group, or one device,
either always or at set times.

![Services and schedules](docs/screenshots/14-services-schedules.png)

1. Click a template: **Bedtime** (no internet 22:00-06:00), **Homework** (no games and social Mon-Fri
   16:00-19:00), **Block TikTok always**, **Games only on weekends**, or **+ Custom control**.
2. Choose who it applies to, tick services (or *Block ALL internet*), and optionally set days and times.
   Windows can cross midnight.

   ![Schedule form](docs/screenshots/15-schedule-form.png)

3. Rules that are in force right now show an **active now** tag. Use the switch to suspend a control without deleting it.

## Step 12: Firewall: app control per device and MAC blocking

The **Firewall** page has two tabs, plus an *Enforcement* card that decides how hard the rules are enforced.

### 12.1 Choose who may run which app

**App control per device** is a grid: one row per app (37 apps in 8 categories: video, social, games,
messaging, music, AI, dating, filter-bypass), one column per configured device, plus an **All devices**
column that acts as the default.

![App control per device](docs/screenshots/26-firewall-app-control.png)

Click a cell to cycle its mode:

| Mode | Meaning |
|---|---|
| `·` not set | inherit from *All devices* (shown faded with a dashed border) |
| `✕ Block` | the app never works on this device |
| `⏰ Curfew` | the app works, but is blocked during this device's curfew (e.g. after 22:00) |
| `✓ Allow` | always allowed, even if a group schedule (e.g. "No TikTok for Kids") would block it; only "Internet off" overrides it |

Each category row has a **set all for [device] → Block / Curfew / Allow / Clear** shortcut, e.g. *Games → Curfew*
for the PlayStation in one click.

### 12.2 Set the curfew time (customizable per device)

Click the **⏰ time** under a device name. The default for all devices is **22:00-06:00 every day**;
give any device its own window and days. Windows can cross midnight.

![Curfew for one device](docs/screenshots/27-firewall-curfew.png)

Example from the screenshots: Omar's iPad has TikTok and Fortnite **blocked**, YouTube / Instagram /
Snapchat / Roblox / Discord on **curfew from 21:00 to 06:30**, while Minecraft and ChatGPT are **always allowed**
for school. The PlayStation has all games on curfew 22:00-07:00 on school nights (Sun-Thu).

### 12.3 Block MAC addresses from the internet

**MAC address blocking** cuts a device off completely, **always** or **only at certain times**
(e.g. every school night 23:00-07:00). It also works for devices the Pi has never seen: just type the MAC.

![MAC blocking](docs/screenshots/28-firewall-mac-blocking.png)

Click **+ Block a MAC address**, pick a known device or type a MAC, optionally tick *Only at certain times*:

![Block a MAC](docs/screenshots/29-firewall-block-mac-form.png)

You can also click **Block MAC** next to any device on the *Network devices* page. The *Now* column shows
whether each block is in force at this moment, and the firewall switches scheduled blocks on and off by itself.

Every firewall decision appears in the **Query log** (filter *Blocked by firewall*):

![Firewall in the query log](docs/screenshots/30-firewall-query-log.png)

### 12.4 How strongly is it enforced? DNS mode vs. Bridge mode

| | **DNS mode** (default) | **Bridge mode** (recommended for a firewall) |
|---|---|---|
| Hardware | nothing extra | USB 3 Gigabit Ethernet adapter |
| App blocks / curfews | the app's names stop resolving | same, **and** devices cannot use another DNS |
| MAC block | device gets `0.0.0.0` for every name | **every frame from/to the MAC is dropped** (no DHCP, no internet) |
| Hard-coded DNS (8.8.8.8) / DoH / VPN | can bypass | DNS and DoT to anything but the Pi dropped, DoH/DoQ to public resolvers dropped |
| Takes effect | new lookups (apps may keep cached addresses up to their TTL) | immediately |

In both modes, Smart PieHOLE answers the Firefox canary (`use-application-dns.net`) and iCloud Private Relay
(`mask.icloud.com`) with NXDOMAIN, which tells those clients to stop bypassing local DNS.

### 12.5 Set up Bridge mode

```
  Internet ── ISP router (DHCP, NAT) ──eth0── [ Raspberry Pi 5 : br0 ] ──eth1 (USB 3)── Wi-Fi access point / switch ── your devices
                                              Smart PieHOLE + nftables
```

1. Turn the ISP router's own Wi-Fi off (or keep it only for guests), and use a separate Wi-Fi access point
   or mesh in *access point / bridge* mode. All home devices must connect **behind** the Pi.
2. Plug the router into the Pi's built-in port (`eth0`) and the access point / switch into the USB adapter (`eth1`).
3. On the Pi, check the adapter's name with `ip -br link`, then create the bridge (the Pi keeps one IP):
   ```bash
   sudo /opt/smart-piehole/tools/setup-bridge.sh eth0 eth1 192.168.1.2/24 192.168.1.1
   ```
   To undo: `sudo /opt/smart-piehole/tools/setup-bridge.sh --revert`
4. In the console: **Firewall → Bridge mode**. The card shows *rules active* and the bridge ports.
5. Optional: run the packet self-test. It builds a throw-away virtual network, so it is safe on a live system:
   ```bash
   cd /opt/smart-piehole && sudo tools/firewall_selftest.sh
   # 1) no block      : client -> router ping OK
   # 2) MAC blocked   : client -> router ping DROPPED (PASS)
   # 3) MAC unblocked : ping OK again (PASS)
   # 4) DNS to non-Pi : DROPPED, device must use the Pi (PASS)
   ```
6. Check the live rules any time with `sudo nft list table bridge piehole`.

Enforcement options on the same card: *Force all devices to use the Pi for DNS*, *Block encrypted DNS (DoH/DoT)*,
*Switch off Firefox DoH and iCloud Private Relay*, and **Exempt MACs** (e.g. a work laptop that must use its
company VPN DNS).

> Throughput depends on the USB adapter; a Pi 5 with a good USB 3 Gigabit adapter is usually fast enough for
> typical home fibre plans, but measure your own line. If the Pi is switched off, devices behind it lose
> internet, so keep its power supply reliable (or plug the AP straight into the router to bypass the Pi).

## Step 13: Review what the AI learned

**Learned & suspects** (the red badge in the menu counts domains waiting for review):

![AI review](docs/screenshots/11-ai-review.png)

- **Settings panel:** auto-block and suspect thresholds (sliders), auto-learning, strict mode
  (block suspects too), CNAME-cloak detection, hourly limit, and **Retrain model now**.
- **Test a domain:** see the score and the reasons behind it.
- **Suspects to review:** borderline domains. **Block for all** or **Not an ad**. Each click trains the model.
- **Auto-learned list:** everything the AI added, with the evidence. **Wrong: allow** removes it, allowlists it,
  and corrects the model so similar names are not flagged again.

![Learned list](docs/screenshots/12-ai-learned.png)

## Step 14: Allow and deny rules

**Domains allow / deny** manages your own rules: exact domain, domain + subdomains, or regex, applied to
everyone, selected groups, or one device. Allow rules always win over deny rules, adlists and the AI.

![Domain rules](docs/screenshots/13-domains.png)

## Step 15: Manage adlists

**Adlists & gravity** controls the blocklists:
- add a list by URL or with one click from the suggestions (threat intelligence, gambling, adult content, TikTok and Windows telemetry)
- switch lists on or off, and assign a list to specific groups (e.g. the adult list only for *Kids*)
- **Update gravity + retrain AI** downloads every list and retrains the model, with a live log

![Adlists](docs/screenshots/16-adlists.png)

## Step 16: Search and simulate

Not sure why something is blocked? **Search & simulate** shows which adlists contain the domain, which rules match,
what the AI thinks, and **the exact verdict for every device**. Here `fortnite.com` is blocked only for Omar's PS5:

![Search and simulate](docs/screenshots/20-search-simulate.png)

## Step 17: Query log

Filter by domain, device, status (blocked by adlist / AI / rule, suspects, CNAME cloaking...), query type and
period. Turn on **Live tail** to watch queries arrive. Every row has **Block…** or **Allow…** for everyone,
a group, or just that device.

![Query log](docs/screenshots/10-query-log.png)

## Step 18: Local DNS, settings, password

**Local DNS records:** give local devices easy names (`nas.home`, `printer.home`), A, AAAA or CNAME.

![Local DNS](docs/screenshots/19-local-dns.png)

**Settings:** upstream DNS with presets (Cloudflare, Quad9, Google, Cloudflare Family, local Unbound),
block reply type, privacy level (0 show all, 1 hide domains, 2 hide domains and clients, 3 no query log),
log retention, daily update time, button pause time, and **change the admin password** (do this first).

![Settings](docs/screenshots/21-settings.png)

## Step 19: System health, audit log, backup

**System & health:** Pi 5 model, CPU temperature, fan speed, load, memory, disk, database size, DNS cache and
upstream latency, plus actions: flush cache, flush query log, restart service, reboot, power off.

![System](docs/screenshots/22-system.png)

**Audit log:** every login (including failed ones) and every change, with user and IP.

![Audit log](docs/screenshots/23-audit.png)

**Backup & restore:** one JSON file with groups, clients, rules, adlists, schedules, local DNS, the AI-learned
domains, your AI corrections and settings. Restore it on a new Pi to get the same setup.

![Backup](docs/screenshots/24-backup.png)

---

## Front panel behaviour

| Indicator / action | Meaning |
|---|---|
| Green solid | protecting |
| Green slow blink | blocking paused |
| Red flash | a query was just blocked |
| Blue 3 blinks | a **new ad domain was learned** |
| Blue blip every 2 s | auto-learning is off |
| Button tap | pause / resume blocking (5 min) |
| Button hold 3-8 s | toggle auto-learning |
| Button hold 10 s | safe shutdown |
| OLED | IP, queries, blocked, % blocked, learned count, mode |

## Configuration file

`/etc/smart-piehole/piehole.toml` (see [`config/piehole.toml`](config/piehole.toml)) holds the start-up defaults:
listen address, upstreams, blocklist sources, AI thresholds, protected domains, web port and credentials,
GPIO pins, data directory, retention and privacy level. Most of it can also be changed live from the console.
After editing the file: `sudo systemctl restart smart-piehole`.

Tips:
- More aggressive: lower *auto-block* to 80 or turn on *strict mode*.
- More cautious: raise it to 90 and review the suspects weekly.
- More privacy: run `unbound` on port 5335 and choose the *Local Unbound* upstream preset.

## REST API

Same login as the console, or HTTP Basic auth for scripts.

| Area | Endpoints |
|---|---|
| Stats | `/api/stats/{summary,history,clients_history,breakdown,top,learning,device/<ip>}` |
| Query log | `/api/queries` |
| AI | `/api/ai/{status,learned,suspects,score,confirm,dismiss,reject,unlearn,retrain}` |
| Policy | `/api/rules`, `/api/groups`, `/api/clients`, `/api/controls`, `/api/services` |
| Devices | `/api/devices`, `/api/devices/<ip>/{pause,internet,block,name}` |
| Lists | `/api/adlists`, `/api/gravity/{update,status}`, `/api/localdns`, `/api/search` |
| Firewall | `/api/firewall/{status,settings}`, `/api/macblocks`, `/api/appfw`, `/api/appfw/{rule,curfew}` |
| System | `/api/settings`, `/api/system`, `/api/messages`, `/api/audit`, `/api/teleporter/{export,import}`, `/api/blocking`, `/api/learning` |

```bash
curl -u admin:PASS "http://192.168.1.2:8080/api/stats/summary?hours=24"
# switch a device's internet off
curl -u admin:PASS -H 'Content-Type: application/json' -d '{"off":true}' \
     http://192.168.1.2:8080/api/devices/192.168.1.50/internet
# block a MAC every night 22:00-06:00
curl -u admin:PASS -H 'Content-Type: application/json' \
     -d '{"mac":"8c:85:90:4d:22:e1","name":"PS5","scheduled":true,"start":"22:00","end":"06:00"}' \
     http://192.168.1.2:8080/api/macblocks
# TikTok on curfew for client #5 (the Firewall page shows client ids)
curl -u admin:PASS -H 'Content-Type: application/json' -d '{"client_id":5,"app":"tiktok","mode":"curfew"}' \
     http://192.168.1.2:8080/api/appfw/rule
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| Service fails with "address already in use" | another DNS server owns port 53: `sudo ss -lunp \| grep :53` and disable it |
| A website broke | query log → find the blocked domain → **Allow…** (also teaches the AI) |
| All queries show the router as the client | router is proxying DNS; set the Pi as the DHCP DNS server (Step 6) |
| Devices are not filtered | router still hands out another DNS, or browsers use DNS-over-HTTPS |
| A phone's rules stopped working | its private MAC changed; set "Private Wi-Fi address" to fixed and re-configure it |
| A blocked app still works for a while (DNS mode) | the device cached the address; it stops at the record's TTL, or use Bridge mode for an immediate cut |
| A child gets around the firewall with a VPN or another DNS | use Bridge mode and block the *VPN apps* and *Encrypted DNS* rows for that device |
| Firewall card says "not applied" | `sudo nft list ruleset`, check the bridge exists (`ip -br link show br0`) and that nftables is installed |
| Everyone lost internet after enabling Bridge mode | run `sudo tools/setup-bridge.sh --revert`, or plug the AP straight into the router |
| OLED blank | `i2cdetect -y 1` must show `3c`; check VCC on pin 1 and SDA/SCL wiring (some modules use `0x3D`) |
| LEDs dark | long leg (anode) to resistor/GPIO, short leg to GND |
| Forgot the admin password | `sudo sqlite3 /var/lib/smart-piehole/piehole.db "DELETE FROM meta WHERE key='password_hash'"` then use the password in `piehole.toml` |

## Project layout and tests

```
├── install.sh                   one-shot installer
├── requirements.txt
├── config/piehole.toml          default configuration
├── systemd/smart-piehole.service
├── docs/                        schematic (svg/png) and screenshots
├── piehole/
│   ├── main.py                  entry point, scheduler, shutdown
│   ├── engine.py                decision pipeline, AI learning, adlists
│   ├── policy.py                groups, devices, rules, services, schedules, app firewall, MAC blocks
│   ├── firewall.py              nftables bridge firewall (MAC drop, DNS/DoH enforcement)
│   ├── classifier.py            Naive Bayes + heuristic scoring
│   ├── dns_server.py            UDP/TCP DNS, cache, failover, CNAME inspection, local DNS
│   ├── blocklist.py             list download/parsing, suffix matching
│   ├── services.py              app catalog (37 apps) used by the firewall and schedules
│   ├── settings.py              runtime settings
│   ├── netinfo.py               device discovery (ARP, PTR) and Pi health
│   ├── db.py                    SQLite storage
│   ├── web.py                   admin console REST API
│   ├── hardware.py              LEDs, button, OLED
│   └── static/                  single-page admin app (HTML/CSS/JS + bundled Chart.js)
├── tools/setup-bridge.sh        turns the Pi into an in-line bridge (Bridge mode)
├── tools/firewall_selftest.sh   real-packet test of the firewall in throw-away namespaces
└── tests/test_piehole.py        29 tests
```

Run the tests on any machine with Python 3.11+:

```bash
pip install dnslib flask tldextract pytest
python -m pytest -q tests/
```

The suite covers blocklist parsing, schedules that cross midnight, end-to-end DNS (adlist blocking, AI
auto-learning, CNAME cloaking, local DNS), per-device rules, group service blocking, the internet-off switch,
pause, allow-over-deny priority, AI feedback, login and CSRF protection, settings validation, backup round-trip,
password change, every API endpoint, the app firewall (block / curfew / allow / inherited / bulk), MAC blocking
(always, scheduled, immune to pause), bypass canaries, and validation of the generated nftables rules.
`tools/firewall_selftest.sh` additionally proves on real packets that MAC blocks and DNS enforcement drop traffic.

## License

Copyright (C) 2026 Ramy Reda

This program is free software: you can redistribute it and/or modify it under the terms of the
**GNU General Public License** as published by the Free Software Foundation, either **version 3** of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but **WITHOUT ANY WARRANTY**; without even the
implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the [LICENSE](LICENSE) file for details.

In short: you may use, study, share and modify Smart PieHOLE, including commercially, but if you distribute it or
a modified version, you must release the source code under the same GPL-3.0 license and keep the copyright notices.

**Third-party component:** `piehole/static/chart.umd.min.js` is [Chart.js](https://www.chartjs.org/),
Copyright (c) Chart.js Contributors, distributed under the MIT License (GPL-compatible). Python dependencies
(dnslib, Flask, tldextract, luma.oled) are installed from PyPI under their own licenses.
