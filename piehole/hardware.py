# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""Front-panel hardware on the Pi 5 GPIO header: 3 LEDs, 1 button, SSD1306 OLED.

Works headless: if gpiozero / luma.oled or the parts are missing, it logs and carries on.
Button:  tap (<1.5 s)  -> pause / resume blocking for `pause_minutes`
         hold 3-8 s    -> toggle auto-learning
         hold >= 10 s  -> safe shutdown
"""
import logging
import socket
import subprocess
import threading
import time

log = logging.getLogger("piehole.hw")


def local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "no network"


class Hardware:
    def __init__(self, cfg, engine):
        self.cfg, self.engine = cfg.hardware, engine
        self.ok = self.blk = self.lrn = self.btn = self.oled = None
        self._stop = threading.Event()
        self._pressed_at = 0.0
        if not self.cfg.enabled:
            return
        try:
            from gpiozero import LED, Button
            self.ok, self.blk, self.lrn = LED(self.cfg.led_ok), LED(self.cfg.led_block), LED(self.cfg.led_learn)
            self.btn = Button(self.cfg.button, pull_up=True, bounce_time=0.05)
            self.btn.when_pressed = self._pressed
            self.btn.when_released = self._released
            log.info("GPIO ready (LEDs %s/%s/%s, button %s)", self.cfg.led_ok, self.cfg.led_block,
                     self.cfg.led_learn, self.cfg.button)
        except Exception as e:
            log.warning("GPIO not available (%s), running without LEDs/button", e)
        if self.cfg.oled:
            try:
                from luma.core.interface.serial import i2c
                from luma.oled.device import ssd1306
                self.oled = ssd1306(i2c(port=1, address=self.cfg.oled_i2c_address), width=128, height=64)
                log.info("OLED ready at 0x%02X", self.cfg.oled_i2c_address)
            except Exception as e:
                log.warning("OLED not available (%s)", e)
        engine.listeners.append(self.on_event)

    # ---------- events ----------
    def on_event(self, event, _domain):
        if event == "blocked" and self.blk:
            self.blk.blink(on_time=0.04, off_time=0.01, n=1, background=True)
        elif event == "learned" and self.lrn:
            self.lrn.blink(on_time=0.15, off_time=0.15, n=3, background=True)
        elif event in ("pause", "resume", "learning"):
            self._status_led()

    def _status_led(self):
        if not self.ok:
            return
        if self.engine.paused:
            self.ok.blink(on_time=0.5, off_time=0.5)          # slow blink = paused
        else:
            self.ok.on()                                       # solid = protecting
        if self.lrn:
            if self.engine.learning:
                self.lrn.off()
            else:
                self.lrn.blink(on_time=0.1, off_time=2.0)      # short blip = learning off

    def _pressed(self):
        self._pressed_at = time.time()

    def _released(self):
        held = time.time() - self._pressed_at
        if held >= 10:
            log.warning("button held %.0fs: shutting down", held)
            self._message("Shutting down...")
            subprocess.run(["sudo", "-n", "/usr/bin/systemctl", "poweroff"], check=False)
        elif held >= 3:
            self.engine.set_learning(not self.engine.learning)
        elif held < 1.5:
            self.engine.pause(0 if self.engine.paused else self.cfg.pause_minutes * 60)

    # ---------- OLED ----------
    def _message(self, text):
        if not self.oled:
            return
        from luma.core.render import canvas
        with canvas(self.oled) as draw:
            draw.text((0, 24), text, fill="white")

    def _display_loop(self):
        from luma.core.render import canvas
        ip, last_ip = local_ip(), time.time()
        while not self._stop.wait(2.0):
            if time.time() - last_ip > 60:
                ip, last_ip = local_ip(), time.time()
            st = self.engine.stats
            q, b = st.get("queries", 0), st.get("blocked", 0)
            pct = 100 * b / q if q else 0
            learned = sum(1 for s in self.engine.custom.values() if s in ("learned", "cname"))
            if self.engine.paused:
                left = self.engine.paused_until - time.time()
                mode = "PAUSED" if left == float("inf") else f"PAUSED {int(left)}s"
            else:
                mode = "LEARNING" if self.engine.learning else "BLOCKING"
            try:
                with canvas(self.oled) as d:
                    d.rectangle((0, 0, 127, 12), fill="white")
                    d.text((2, 1), "Smart PieHOLE", fill="black")
                    d.text((0, 15), ip, fill="white")
                    d.text((0, 26), f"Q {q:,}  B {b:,}", fill="white")
                    d.text((0, 37), f"Blocked {pct:4.1f}%  L {learned}", fill="white")
                    d.text((0, 50), mode + ("  *" + self.engine.busy[:6] if self.engine.busy else ""), fill="white")
            except Exception as e:
                log.debug("oled draw failed: %s", e)

    def start(self):
        self._status_led()
        if self.oled:
            threading.Thread(target=self._display_loop, name="oled", daemon=True).start()

    def stop(self):
        self._stop.set()
        for led in (self.ok, self.blk, self.lrn):
            if led:
                led.off()
        if self.oled:
            try:
                self.oled.cleanup()
            except Exception:
                pass
