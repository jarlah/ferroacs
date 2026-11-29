#!/usr/bin/env python3
"""Record live MP4/WebM demo videos and refreshed screenshots from a running ferroacs server.

Uses headless Chromium over CDP (stdlib only) + ffmpeg (via PATH or nix shell).
Expects a seeded ferroacs server on http://127.0.0.1:18080 (admin / admin-pass).
"""
import base64
import html
import http.server
import json
import os
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

BASE = os.environ.get("FERROACS_DEMO_URL", "http://127.0.0.1:18080")
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SHOTS_DIR = os.path.join(ROOT, "docs", "screenshots")
VIDEOS_DIR = os.path.join(ROOT, "docs", "videos")
PROFILE = os.path.join(ROOT, "target", "shots", "demo-profile")
PORT = 9334


def chromium_bin():
    for path in ["/snap/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/chromium", "/usr/bin/google-chrome"]:
        if os.path.exists(path):
            return path
    found = shutil.which("chromium") or shutil.which("chromium-browser")
    if not found:
        raise RuntimeError("No chromium binary found")
    return found


def login():
    req = urllib.request.Request(
        BASE + "/api/v1/login",
        data=json.dumps({"username": "admin", "password": "admin-pass"}).encode(),
        headers={"content-type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req) as r:
        return r.headers["set-cookie"].split(";")[0].split("=", 1)[1]


def api_get(cookie, path):
    req = urllib.request.Request(
        BASE + path,
        headers={"cookie": f"ferroacs_ui={cookie}"},
    )
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read().decode())


class WS:
    def __init__(self, url):
        host, path = url[len("ws://"):].split("/", 1)
        h, p = host.split(":")
        self.s = socket.create_connection((h, int(p)))
        self.s.settimeout(15.0)
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall(
            f"GET /{path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += self.s.recv(4096)
        self.rest = buf.split(b"\r\n\r\n", 1)[1]
        self.id = 0

    def _recv(self, n):
        while len(self.rest) < n:
            chunk = self.s.recv(1 << 20)
            if not chunk:
                raise EOFError("WebSocket closed")
            self.rest += chunk
        d, self.rest = self.rest[:n], self.rest[n:]
        return d

    def send(self, obj):
        data = json.dumps(obj).encode()
        hdr = bytearray([0x81])
        n = len(data)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            hdr += bytes([0x80 | 127]) + struct.pack(">Q", n)
        mask = os.urandom(4)
        self.s.sendall(bytes(hdr) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv(self):
        msg = b""
        while True:
            b1, b2 = self._recv(2)
            n = b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._recv(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._recv(8))[0]
            msg += self._recv(n)
            if b1 & 0x80:
                return json.loads(msg)

    def call(self, method, **params):
        self.id += 1
        self.send({"id": self.id, "method": method, "params": params})
        while True:
            m = self.recv()
            if m.get("id") == self.id:
                return m.get("result", {})


def capture_png(ws):
    res = ws.call("Page.captureScreenshot", format="png")
    return base64.b64decode(res["data"])


def encode_video(frames_dir, out_base, fps=10):
    pattern = os.path.join(frames_dir, "frame_%05d.png")
    mp4 = out_base + ".mp4"
    webm = out_base + ".webm"
    ffmpeg = shutil.which("ffmpeg")
    prefix = [ffmpeg] if ffmpeg else ["nix", "shell", "nixpkgs#ffmpeg", "--command", "ffmpeg"]
    subprocess.run(
        prefix + [
            "-y", "-framerate", str(fps), "-i", pattern,
            "-c:v", "libx264", "-preset", "slow", "-crf", "24",
            "-pix_fmt", "yuv420p", "-movflags", "+faststart",
            mp4,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        prefix + [
            "-y", "-framerate", str(fps), "-i", pattern,
            "-c:v", "libvpx-vp9", "-crf", "33", "-b:v", "0",
            "-row-mt", "1", "-pix_fmt", "yuv420p",
            webm,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    print(f"Encoded {mp4} ({os.path.getsize(mp4)//1024} KB) and {webm} ({os.path.getsize(webm)//1024} KB)")


def add_banner(ws, label, step_idx, total_steps):
    js = f"""(() => {{
        let b = document.getElementById('ferro-demo-caption');
        if (!b) {{
            b = document.createElement('div');
            b.id = 'ferro-demo-caption';
            b.style.cssText = 'position:fixed;bottom:18px;left:50%;transform:translateX(-50%);z-index:99999;'
                + 'background:rgba(15,23,42,0.92);color:#f8fafc;padding:10px 18px;border-radius:999px;'
                + 'font:600 14px/1.3 system-ui,-apple-system,sans-serif;box-shadow:0 12px 32px rgba(0,0,0,0.35);'
                + 'border:1px solid rgba(148,163,184,0.28);display:flex;align-items:center;gap:10px;';
            document.body.appendChild(b);
        }}
        b.innerHTML = '<span style="background:#10b981;color:#052e16;font-weight:700;padding:2px 8px;border-radius:999px;font-size:12px;">{step_idx}/{total_steps}</span><span>{html.escape(label)}</span>';
    }})()"""
    ws.call("Runtime.evaluate", expression=js)


def record_hold(ws, frames_dir, counter, count, sleep_s=0.05):
    png = capture_png(ws)
    for _ in range(count):
        counter[0] += 1
        with open(os.path.join(frames_dir, f"frame_{counter[0]:05d}.png"), "wb") as f:
            f.write(png)
    if sleep_s > 0:
        time.sleep(sleep_s)


def record_scroll(ws, frames_dir, counter, target_y, steps=10):
    for i in range(1, steps + 1):
        y = int(target_y * i / steps)
        ws.call("Runtime.evaluate", expression=f"window.scrollTo(0, {y})")
        time.sleep(0.05)
        counter[0] += 1
        with open(os.path.join(frames_dir, f"frame_{counter[0]:05d}.png"), "wb") as f:
            f.write(capture_png(ws))


def build_terminal_html(steps):
    # Renders a crisp macOS-style terminal showing real captured CLI commands & outputs.
    blocks_json = json.dumps(steps)
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:radial-gradient(circle at 20% 20%,#1e293b,#090d16 70%);min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;color:#e2e8f0;padding:32px}}
.win{{width:1200px;height:650px;background:#0b1120;border:1px solid #334155;border-radius:16px;box-shadow:0 30px 80px rgba(0,0,0,.65);overflow:hidden;display:flex;flex-direction:column}}
.bar{{height:42px;background:#111827;border-bottom:1px solid #1e293b;display:flex;align-items:center;padding:0 16px;gap:8px}}
.dot{{width:12px;height:12px;border-radius:50%}}
.d1{{background:#ef4444}}.d2{{background:#f59e0b}}.d3{{background:#10b981}}
.title{{margin-left:12px;color:#94a3b8;font-size:13px;font-weight:600}}
.tag{{margin-left:auto;background:rgba(16,185,129,.15);color:#34d399;border:1px solid rgba(16,185,129,.35);padding:3px 10px;border-radius:999px;font-size:12px}}
.body{{padding:22px 26px;flex:1;overflow:hidden;font-size:15px;line-height:1.52;white-space:pre-wrap;word-break:break-word}}
.prompt{{color:#38bdf8;font-weight:700}}
.cmd{{color:#f8fafc;font-weight:600}}
.comment{{color:#64748b}}
.out{{color:#cbd5e1;margin:4px 0 14px 0;display:block}}
.ok{{color:#34d399}}
.cursor{{display:inline-block;width:9px;height:17px;background:#38bdf8;vertical-align:middle;margin-left:2px}}
</style></head>
<body>
<div class="win">
  <div class="bar"><span class="dot d1"></span><span class="dot d2"></span><span class="dot d3"></span>
    <span class="title">ferroacs CLI — Live TR-069 &amp; TR-369 Provisioning &amp; On-Demand Commands</span>
    <span class="tag">live server output</span>
  </div>
  <div class="body" id="term"></div>
</div>
<script>
const STEPS = {blocks_json};
window.renderState = function(stepIdx, charCount, showOut) {{
  const el = document.getElementById('term');
  let html = '';
  const start = Math.max(0, stepIdx - 2);
  for (let i = start; i <= stepIdx; i++) {{
    const s = STEPS[i];
    if (s.comment) html += '<div class="comment"># ' + s.comment + '</div>';
    const cmdText = i === stepIdx ? s.cmd.slice(0, charCount) : s.cmd;
    html += '<div><span class="prompt">$ </span><span class="cmd">' + cmdText.replace(/</g,'&lt;') + '</span>' + (i === stepIdx && !showOut ? '<span class="cursor"></span>' : '') + '</div>';
    if (i < stepIdx || showOut) {{
      html += '<span class="out">' + s.out.replace(/</g,'&lt;') + '</span>';
    }}
  }}
  el.innerHTML = html;
}};
</script></body></html>"""


def run_cli(*args):
    cli = os.path.join(ROOT, "target", "debug", "ferroacs")
    env = os.environ.copy()
    env["FERROACS_URL"] = BASE
    env["FERROACS_CREDENTIALS"] = os.path.join(ROOT, "target", "shots", "credentials.json")
    subprocess.run(
        [cli, "login", "--username", "admin"],
        env={**env, "FERROACS_PASSWORD": "admin-pass"},
        capture_output=True,
        check=True,
    )
    res = subprocess.run([cli, *args], env=env, capture_output=True, text=True, check=True)
    lines = res.stdout.strip().splitlines()
    if len(lines) > 12:
        lines = lines[:11] + [f"... ({len(lines) - 11} more lines)"]
    return "\n".join(lines)


def click_tab(ws, tab_name):
    # Wait for Leptos WASM hydration so clicking the tab updates aria-selected="true".
    expr = (
        f"(() => {{ const b = Array.from(document.querySelectorAll('button[role=tab]'))"
        f".find(x => x.textContent.trim() === '{tab_name}');"
        f"if (!b) return 'missing'; b.click(); return b.getAttribute('aria-selected'); }})()"
    )
    for _ in range(25):
        res = ws.call("Runtime.evaluate", expression=expr, returnByValue=True)
        val = res.get("result", {}).get("value")
        time.sleep(0.35)
        check = ws.call(
            "Runtime.evaluate",
            expression=f"Array.from(document.querySelectorAll('button[role=tab]')).find(x => x.textContent.trim() === '{tab_name}')?.getAttribute('aria-selected')",
            returnByValue=True,
        ).get("result", {}).get("value")
        if check == "true":
            return True
    print(f"WARN: tab '{tab_name}' did not activate (last={val})")
    return False


def serve_html_once(content):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            data = content.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def log_message(self, *args):
            pass
    srv = socketserver.TCPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}/"


def main():
    os.makedirs(SHOTS_DIR, exist_ok=True)
    os.makedirs(VIDEOS_DIR, exist_ok=True)
    os.makedirs(PROFILE, exist_ok=True)

    cookie = login()
    devs = api_get(cookie, "/api/v1/devices?limit=5")
    first_dev = devs[0]["device_id"]
    print("Using seeded device:", first_dev)

    # Capture real live CLI outputs for Video 2
    cli_steps = [
        {
            "comment": "Check cluster & fleet status",
            "cmd": "ferroacs status",
            "out": run_cli("status"),
        },
        {
            "comment": "Inspect connected devices",
            "cmd": "ferroacs device list --limit 4",
            "out": run_cli("device", "list", "--limit", "4"),
        },
        {
            "comment": "Queue TR-069 AddObject + GetParameterAttributes + Upload commands",
            "cmd": f"ferroacs device commands {first_dev} --limit 5",
            "out": run_cli("device", "commands", first_dev, "--limit", "5"),
        },
        {
            "comment": "Inspect staged canary firmware rollout job",
            "cmd": "ferroacs job show 1",
            "out": run_cli("job", "show", "1"),
        },
    ]

    chrome = subprocess.Popen(
        [
            chromium_bin(),
            "--headless=new",
            f"--remote-debugging-port={PORT}",
            f"--user-data-dir={PROFILE}",
            "--no-first-run",
            "--hide-scrollbars",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        ws_url = None
        for _ in range(50):
            try:
                tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json"))
                ws_url = next(t["webSocketDebuggerUrl"] for t in tabs if t["type"] == "page")
                break
            except Exception:
                time.sleep(0.2)
        if not ws_url:
            raise RuntimeError("Chromium DevTools did not start")

        ws = WS(ws_url)
        ws.call("Network.enable")
        ws.call("Page.enable")
        ws.call("Runtime.enable")
        ws.call("Network.setCookie", name="ferroacs_ui", value=cookie, domain="127.0.0.1", path="/")

        # 1) Fresh screenshots of the new Device Commands tab (light & dark)
        dev_path = "/devices/" + urllib.parse.quote(first_dev, safe="")
        for theme in ("light", "dark"):
            ws.call("Emulation.setDeviceMetricsOverride", width=1440, height=900, deviceScaleFactor=1, mobile=False)
            ws.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": theme}])
            ws.call("Page.navigate", url=BASE + dev_path)
            time.sleep(3.5)
            click_tab(ws, "commands")
            time.sleep(0.8)
            out_png = os.path.join(SHOTS_DIR, f"device-commands-desktop-{theme}.png")
            with open(out_png, "wb") as f:
                f.write(capture_png(ws))
            print("Saved", out_png)

        # 2) Video 1: Live Web UI Walkthrough (1280x760, 10 fps -> ~18s)
        with tempfile.TemporaryDirectory() as tmp:
            ws.call("Emulation.setDeviceMetricsOverride", width=1280, height=760, deviceScaleFactor=1, mobile=False)
            ws.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": "light"}])
            counter = [0]

            scenes = [
                ("/", "light", "Fleet Dashboard — 400 devices, provisioning health & software versions", None, 22, 180),
                ("/devices", "light", "Device Fleet — instant search across TR-069 & TR-369 endpoints", None, 18, 120),
                (dev_path, "light", "Device Detail — live TR-181 parameter tree & overrides", "parameters", 18, 120),
                (dev_path, "light", "On-Demand Commands — AddObject, Upload, Attributes, USP Operate & more", "commands", 26, 80),
                ("/jobs/1", "light", "Staged Canary Firmware Rollout — percent stages, stop rules & live progress", None, 22, 120),
                ("/reports", "dark", "Dark Mode & Reports — TimescaleDB hourly series & version distribution", None, 24, 0),
            ]
            total = len(scenes)
            for idx, (path, theme, caption, tab_name, hold_frames, scroll_px) in enumerate(scenes, 1):
                ws.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": theme}])
                ws.call("Page.navigate", url=BASE + path)
                time.sleep(3.2)
                if tab_name:
                    click_tab(ws, tab_name)
                    time.sleep(0.6)
                add_banner(ws, caption, idx, total)
                time.sleep(0.2)
                record_hold(ws, tmp, counter, hold_frames, sleep_s=0)
                if scroll_px > 0:
                    record_scroll(ws, tmp, counter, scroll_px, steps=8)
                    record_hold(ws, tmp, counter, 8, sleep_s=0)

            encode_video(tmp, os.path.join(VIDEOS_DIR, "ui-tour"), fps=10)

        # 3) Video 2: Live CLI & Provisioning Terminal Demo (1280x720, 12 fps -> ~15s)
        with tempfile.TemporaryDirectory() as tmp:
            srv, term_url = serve_html_once(build_terminal_html(cli_steps))
            try:
                ws.call("Emulation.setDeviceMetricsOverride", width=1280, height=720, deviceScaleFactor=1, mobile=False)
                ws.call("Page.navigate", url=term_url)
                time.sleep(1.0)
                counter = [0]
                for idx, step in enumerate(cli_steps):
                    cmd_len = len(step["cmd"])
                    for k in range(1, 11):
                        chars = max(1, int(cmd_len * k / 10))
                        ws.call("Runtime.evaluate", expression=f"window.renderState({idx}, {chars}, false)")
                        counter[0] += 1
                        with open(os.path.join(tmp, f"frame_{counter[0]:05d}.png"), "wb") as f:
                            f.write(capture_png(ws))
                    ws.call("Runtime.evaluate", expression=f"window.renderState({idx}, {cmd_len}, true)")
                    record_hold(ws, tmp, counter, 36, sleep_s=0)
                encode_video(tmp, os.path.join(VIDEOS_DIR, "cli-provisioning"), fps=12)
            finally:
                srv.shutdown()

    finally:
        chrome.kill()


if __name__ == "__main__":
    main()
