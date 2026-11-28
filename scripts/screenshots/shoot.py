#!/usr/bin/env python3
"""Headless-Chromium screenshots over the DevTools protocol (stdlib only)."""
import base64, json, os, socket, struct, subprocess, sys, time, urllib.request

BASE = "http://127.0.0.1:18080"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "docs", "screenshots")
PROFILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "target", "shots", "profile")
PORT = 9333

def login():
    req = urllib.request.Request(BASE + "/api/v1/login", data=json.dumps({"username": "admin", "password": "admin-pass"}).encode(),
                                 headers={"content-type": "application/json"}, method="POST")
    with urllib.request.urlopen(req) as r:
        return r.headers["set-cookie"].split(";")[0].split("=", 1)[1]

class WS:
    def __init__(self, url):
        host, path = url[len("ws://"):].split("/", 1)
        h, p = host.split(":")
        self.s = socket.create_connection((h, int(p)))
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall(f"GET /{path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += self.s.recv(4096)
        self.rest = buf.split(b"\r\n\r\n", 1)[1]
        self.id = 0
    def _recv(self, n):
        while len(self.rest) < n:
            self.rest += self.s.recv(1 << 20)
        d, self.rest = self.rest[:n], self.rest[n:]
        return d
    def send(self, obj):
        data = json.dumps(obj).encode()
        hdr = bytearray([0x81])
        n = len(data)
        if n < 126: hdr.append(0x80 | n)
        elif n < 65536: hdr += bytes([0x80 | 126]) + struct.pack(">H", n)
        else: hdr += bytes([0x80 | 127]) + struct.pack(">Q", n)
        mask = os.urandom(4)
        self.s.sendall(bytes(hdr) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
    def recv(self):
        msg = b""
        while True:
            b1, b2 = self._recv(2)
            n = b2 & 0x7F
            if n == 126: n = struct.unpack(">H", self._recv(2))[0]
            elif n == 127: n = struct.unpack(">Q", self._recv(8))[0]
            msg += self._recv(n)
            if b1 & 0x80: return json.loads(msg)
    def call(self, method, **params):
        self.id += 1
        self.send({"id": self.id, "method": method, "params": params})
        while True:
            m = self.recv()
            if m.get("id") == self.id:
                return m.get("result", {})

def main():
    cookie = login()
    prof = PROFILE
    os.makedirs(OUT, exist_ok=True)
    chrome = subprocess.Popen(["/usr/bin/chromium-browser", "--headless=new", f"--remote-debugging-port={PORT}", f"--user-data-dir={prof}",
                               "--no-first-run", "--hide-scrollbars", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json"))
                ws_url = next(t["webSocketDebuggerUrl"] for t in tabs if t["type"] == "page")
                break
            except Exception:
                time.sleep(0.2)
        ws = WS(ws_url)
        ws.call("Network.enable"); ws.call("Page.enable"); ws.call("Runtime.enable")
        ws.call("Network.setCookie", name="ferroacs_ui", value=cookie, domain="127.0.0.1", path="/")
        sizes = {"phone": (390, 844, True), "tablet": (820, 1180, True), "desktop": (1440, 900, False)}
        for spec in sys.argv[1:]:
            # Optional extra fields: "collapsed" clicks the sidebar collapse button; "js:<code>"
            # runs JavaScript first (open a tab, pick a select option, ...).
            name, path, size, theme, *extra = spec.split("|")
            w, h, mobile = sizes[size]
            ws.call("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=mobile)
            ws.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": theme}])
            ws.call("Page.navigate", url=BASE + path)
            time.sleep(3.5)
            for js in (e[3:] for e in extra if e.startswith("js:")):
                ws.call("Runtime.evaluate", expression=js)
                time.sleep(0.8)
            if "collapsed" in extra:
                ws.call("Runtime.evaluate", expression="document.querySelector('.collapse-btn').click()")
                time.sleep(0.8)
            errs = ws.call("Runtime.evaluate", expression="document.title + ' | ' + (document.querySelector('.state.error h3')||{}).textContent", returnByValue=True)
            shot = ws.call("Page.captureScreenshot", format="png")
            fn = os.path.join(OUT, f"{name}-{size}-{theme}.png")
            open(fn, "wb").write(base64.b64decode(shot["data"]))
            print(fn, errs.get("result", {}).get("value"))
    finally:
        chrome.kill()

main()
