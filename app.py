#!/usr/bin/env python3
"""Bulian Net dual-upstream dashboard. Standard-library only."""
import json, os, socket, struct, time, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

API_HOST = os.getenv("MIKROTIK_HOST", "172.31.255.1")
API_PORT = int(os.getenv("MIKROTIK_PORT", "284"))
API_USER = os.getenv("MIKROTIK_USER", "dashboard-monitor")
API_PASSWORD = os.getenv("MIKROTIK_PASSWORD", "")
WAN1 = os.getenv("WAN1_INTERFACE", "Bulian Net 515")
WAN2 = os.getenv("WAN2_INTERFACE", "Bulian Net 2612")
HTTP_PORT = int(os.getenv("HTTP_PORT", "8090"))
STATIC = Path(__file__).parent / "static"
latency_lock = threading.Lock()

wan_latency_data = {
    "wan1": {
        "latency": None,
        "loss": None,
        "status": "UNKNOWN"
    },
    "wan2": {
        "latency": None,
        "loss": None,
        "status": "UNKNOWN"
    }
}
def enc_len(n):
    if n < 0x80: return bytes([n])
    if n < 0x4000: return bytes([(n >> 8) | 0x80, n & 0xff])
    if n < 0x200000: return bytes([(n >> 16) | 0xc0, (n >> 8) & 0xff, n & 0xff])
    if n < 0x10000000: return bytes([(n >> 24) | 0xe0, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff])
    return b"\xf0" + struct.pack(">I", n)

def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk: raise ConnectionError("RouterOS API closed the connection")
        data += chunk
    return data

def read_len(sock):
    c = recv_exact(sock, 1)[0]
    if c < 0x80: return c
    if c < 0xC0: return ((c & 0x3f) << 8) + recv_exact(sock, 1)[0]
    if c < 0xE0: return ((c & 0x1f) << 16) + struct.unpack(">H", recv_exact(sock, 2))[0]
    if c < 0xF0: return ((c & 0x0f) << 24) + int.from_bytes(recv_exact(sock, 3), "big")
    if c == 0xF0: return struct.unpack(">I", recv_exact(sock, 4))[0]
    raise ValueError("Unsupported RouterOS API length encoding")

def read_sentence(sock):
    words = []
    while True:
        n = read_len(sock)
        if n == 0: return words
        words.append(recv_exact(sock, n).decode("utf-8", "replace"))

def send_sentence(sock, words):
    for word in words:
        raw = word.encode()
        sock.sendall(enc_len(len(raw)) + raw)
    sock.sendall(b"\x00")

def parse_sentence(words):
    out = {"_type": words[0] if words else ""}
    for w in words[1:]:
        if w.startswith("=") and "=" in w[1:]:
            k, v = w[1:].split("=", 1)
            out[k] = v
    return out

class RouterAPI:
    def __enter__(self):
        self.sock = socket.create_connection((API_HOST, API_PORT), timeout=4)
        self.sock.settimeout(5)
        send_sentence(self.sock, ["/login", f"=name={API_USER}", f"=password={API_PASSWORD}"])
        reply = read_sentence(self.sock)
        if reply and reply[0] == "!trap":
            raise RuntimeError("API login ditolak; periksa user/password dan izin API.")
        return self

    def __exit__(self, *_):
        try: self.sock.close()
        except Exception: pass

    def command(self, path, *args):
        send_sentence(self.sock, [path, *args])
        rows = []
        while True:
            words = read_sentence(self.sock)
            if not words: continue
            if words[0] == "!re":
                rows.append(parse_sentence(words))
            elif words[0] == "!trap":
                err = parse_sentence(words).get("message", "RouterOS API trap")
                raise RuntimeError(err)
            elif words[0] == "!done":
                return rows

def as_int(value, default=0):
    try: return int(float(value))
    except (TypeError, ValueError): return default

def collect():
    if not API_PASSWORD:
        raise RuntimeError("Password API belum dipasang pada environment container.")
    with RouterAPI() as api:
        resources = api.command("/system/resource/print",
            "=.proplist=uptime,cpu-load,free-memory,total-memory,version,cpu-count")
        r = resources[0] if resources else {}
        health = api.command("/system/health/print", "=.proplist=name,value")
        health_map = {x.get("name","").lower(): x.get("value","") for x in health}
       
        def traffic(iface):
            rows = api.command("/interface/monitor-traffic",
                f"=interface={iface}", "=once=")
            x = rows[0] if rows else {}
            return {
                "rx": as_int(x.get("rx-bits-per-second")),
                "tx": as_int(x.get("tx-bits-per-second")),
                "running": True
            }

        wan1 = traffic(WAN1)
        wan2 = traffic(WAN2)

        routes = api.command("/ip/route/print",
            "=.proplist=dst-address,active,comment,gateway")
        active1 = any(x.get("dst-address") == "0.0.0.0/0"
                      and x.get("active") == "true"
                      and x.get("comment","").startswith("FAILOVER-MAIN-ISP1")
                      for x in routes)
        active2 = any(x.get("dst-address") == "0.0.0.0/0"
                      and x.get("active") == "true"
                      and x.get("comment","").startswith("FAILOVER-MAIN-ISP2")
                      for x in routes)

        # Read the newest log entries; the dashboard displays a small tail only.
        logs = api.command("/log/print", "=.proplist=time,topics,message")
        logs = [{"time": x.get("time",""), "topics": x.get("topics",""),
                 "message": x.get("message","")} for x in logs[-12:]]
        with latency_lock:
            latency_snapshot = {
                key: dict(value)
                for key, value in wan_latency_data.items()
            }
        return {
            "ok": True, "timestamp": int(time.time()),
            "router": {
                "version": r.get("version",""),
                "uptime": r.get("uptime",""),
                "cpu": as_int(r.get("cpu-load")),
                "freeMemory": as_int(r.get("free-memory")),
                "totalMemory": as_int(r.get("total-memory")),
                "temperature": next((v for k,v in health_map.items() if "temperature" in k or k in ("cpu-temperature","temperature")), None)
            },
            "wan1": {
    **wan1,
    **latency_snapshot["wan1"],
    "active": active1
},
"wan2": {
    **wan2,
    **latency_snapshot["wan2"],
    "active": active2
},
            "logs": logs
        }

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def send_bytes(self, code, data, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/status":
            try:
                payload = json.dumps(collect()).encode()
                self.send_bytes(200, payload, "application/json; charset=utf-8")
            except Exception as e:
                self.send_bytes(503, json.dumps({"ok":False,"error":str(e)}).encode(), "application/json; charset=utf-8")
        elif path == "/logo.png":
            p = STATIC / "bulian-net-logo.png"
            self.send_bytes(200, p.read_bytes(), "image/png")
        elif path in ("/", "/index.html"):
            p = STATIC / "index.html"
            self.send_bytes(200, p.read_bytes(), "text/html; charset=utf-8")
        else:
            self.send_bytes(404, b"Not found", "text/plain")
    def do_POST(self):
        if self.path != "/api/wan-latency":
            self.send_bytes(404, b"Not found", "text/plain")
            return

        if self.client_address[0] != "172.31.255.1":
            self.send_bytes(403, b"Forbidden", "text/plain")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 1 or length > 4096:
                raise ValueError("Invalid length")

            payload = json.loads(self.rfile.read(length))

            updated = {}
            for key in ("wan1", "wan2"):
                item = payload.get(key)
                if not isinstance(item, dict):
                    raise ValueError("Invalid WAN data")

                latency = item.get("latency")
                loss = item.get("loss")
                status = item.get("status")

                if latency is not None:
                    latency = float(latency)
                    if not 0 <= latency <= 60000:
                        raise ValueError("Invalid latency")

                if loss is not None:
                    loss = float(loss)
                    if not 0 <= loss <= 100:
                        raise ValueError("Invalid loss")

                if status not in ("ONLINE", "OFFLINE"):
                    raise ValueError("Invalid status")

                updated[key] = {
                    "latency": latency,
                    "loss": loss,
                    "status": status
                }

            with latency_lock:
                wan_latency_data.update(updated)

            self.send_bytes(200, b'{"ok":true}', "application/json")

        except Exception:
            self.send_bytes(400, b'{"ok":false}', "application/json")
if __name__ == "__main__":
    print(f"Bulian Net dashboard listening on 0.0.0.0:{HTTP_PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), Handler).serve_forever()
