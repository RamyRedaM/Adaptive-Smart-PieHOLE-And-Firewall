#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
# Smart PieHOLE installer for Raspberry Pi 5 (Raspberry Pi OS Bookworm/Trixie 64-bit)
# Usage:  sudo ./install.sh
set -euo pipefail

APP=/opt/smart-piehole
ETC=/etc/smart-piehole
DATA=/var/lib/smart-piehole
SRC="$(cd "$(dirname "$0")" && pwd)"

[[ $EUID -eq 0 ]] || { echo "Run with sudo"; exit 1; }
grep -q "Raspberry Pi 5" /proc/device-tree/model 2>/dev/null || echo "WARNING: this is not a Raspberry Pi 5, continuing anyway"

echo "==> Installing system packages"
apt-get update
apt-get install -y python3 python3-venv python3-pip python3-gpiozero python3-lgpio python3-pil \
                   i2c-tools dnsutils libopenjp2-7 curl nftables

echo "==> Enabling I2C (for the OLED)"
if command -v raspi-config >/dev/null; then raspi-config nonint do_i2c 0 || true; fi

echo "==> Checking that port 53 is free"
if ss -lunp | grep -q ':53 '; then
  echo "Something already listens on port 53:"; ss -lunp | grep ':53 '
  for svc in pihole-FTL dnsmasq systemd-resolved bind9 unbound; do
    if systemctl is-active --quiet "$svc"; then
      echo "   stopping and disabling $svc"; systemctl disable --now "$svc" || true
    fi
  done
fi

echo "==> Creating service user"
id piehole >/dev/null 2>&1 || useradd --system --home "$DATA" --shell /usr/sbin/nologin piehole
for g in gpio i2c; do getent group $g >/dev/null && usermod -aG $g piehole; done

echo "==> Copying application to $APP"
mkdir -p "$APP" "$ETC" "$DATA"
rm -rf "$APP/piehole"
cp -r "$SRC/piehole" "$SRC/tools" "$SRC/requirements.txt" "$APP/"
python3 -m venv --system-site-packages "$APP/venv"
"$APP/venv/bin/pip" install --upgrade pip -q
"$APP/venv/bin/pip" install -r "$APP/requirements.txt" -q

if [[ ! -f "$ETC/piehole.toml" ]]; then
  cp "$SRC/config/piehole.toml" "$ETC/piehole.toml"
  PW="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 16)"
  sed -i "s/password = \"change-me\"/password = \"$PW\"/" "$ETC/piehole.toml"
  echo "   dashboard password generated: $PW   (stored in $ETC/piehole.toml)"
fi
chown -R piehole:piehole "$DATA"
chown root:piehole "$ETC/piehole.toml"; chmod 640 "$ETC/piehole.toml"

echo "==> Allowing the button / admin console to power off or reboot the Pi"
echo "piehole ALL=(root) NOPASSWD: /usr/bin/systemctl poweroff, /usr/bin/systemctl reboot" > /etc/sudoers.d/smart-piehole
chmod 440 /etc/sudoers.d/smart-piehole

echo "==> Installing systemd service"
cp "$SRC/systemd/smart-piehole.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now smart-piehole

IP="$(hostname -I | awk '{print $1}')"
sleep 3
echo
echo "======================================================================"
echo " Smart PieHOLE is running."
echo "   Dashboard : http://$IP:8080   (user: admin)"
echo "   Test      : dig @$IP doubleclick.net    -> should return 0.0.0.0"
echo "   Logs      : journalctl -u smart-piehole -f"
echo " First boot downloads the blocklists and trains the model (1-3 min)."
echo " NEXT: give the Pi a static IP, then set your router's DHCP DNS to $IP"
echo "======================================================================"
