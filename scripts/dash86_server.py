#!/usr/bin/env python3
"""Zero-dependency HTTP `/metrics` telemetry server for `elks_dash` (/bin/dash86).

Serves live host metrics (hostname, CPU load, memory estimate, uptime, clock,
and a rolling 24-sample CPU history) to a real IBM PS/2 Model 25 or ELKS emulator
over `serial-nat`:

    python3 scripts/dash86_server.py --port 8080
    # On ELKS: dash86 10.0.2.2 8080
"""

from __future__ import annotations

import argparse
import collections
import http.server
import os
import socket
import subprocess
import time

START_TS = time.time()
HISTORY: collections.deque[int] = collections.deque([20] * 24, maxlen=24)


def read_cpu_pct() -> int:
    try:
        load1 = os.getloadavg()[0]
        ncpu = max(1, os.cpu_count() or 1)
        return max(1, min(100, int(round((load1 / ncpu) * 100))))
    except OSError:
        return 25


def read_mem_pct() -> int:
    # Fast best-effort estimate on Linux (/proc/meminfo) or macOS (vm_stat).
    if os.path.exists("/proc/meminfo"):
        info = {}
        with open("/proc/meminfo", encoding="ascii", errors="ignore") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    info[parts[0].rstrip(":")] = int(parts[1])
        total = info.get("MemTotal", 0)
        avail = info.get("MemAvailable", info.get("MemFree", 0))
        if total > 0:
            return max(1, min(100, int(round(((total - avail) / total) * 100))))
    try:
        out = subprocess.check_output(["vm_stat"], text=True, stderr=subprocess.DEVNULL)
        pages = {}
        for line in out.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                v = v.strip().rstrip(".")
                if v.isdigit():
                    pages[k.strip()] = int(v)
        active = pages.get("Pages active", 0) + pages.get("Pages wired down", 0)
        free = pages.get("Pages free", 0) + pages.get("Pages inactive", 0) + pages.get("Pages speculative", 0)
        if active + free > 0:
            return max(1, min(100, int(round((active / (active + free)) * 100))))
    except Exception:
        pass
    return 50


def format_uptime() -> str:
    secs = int(time.time() - START_TS)
    hrs, rem = divmod(secs, 3600)
    mins = rem // 60
    days, hrs = divmod(hrs, 24)
    return f"{days}d {hrs:02d}:{mins:02d}"


def build_metrics_payload(link_msg: str) -> bytes:
    cpu = read_cpu_pct()
    mem = read_mem_pct()
    HISTORY.append(cpu)
    net = min(100, max(5, (cpu // 2) + 12))
    temp = min(95, max(35, 38 + (cpu * 4) // 10))
    host = socket.gethostname().split(".")[0][:18]
    clock = time.strftime("%H:%M:%S")
    hist_str = ",".join(str(v) for v in HISTORY)
    body = (
        f"host={host}\n"
        f"cpu={cpu}\n"
        f"mem={mem}\n"
        f"net={net}\n"
        f"temp={temp}\n"
        f"up={format_uptime()}\n"
        f"clock={clock}\n"
        f"msg={link_msg}\n"
        f"hist={hist_str}\n"
    )
    return body.encode("ascii")


class MetricsHandler(http.server.BaseHTTPRequestHandler):
    link_msg = "SERIAL-NAT OK"

    def do_GET(self) -> None:
        payload = build_metrics_payload(self.link_msg)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt: str, *args) -> None:
        print(f"[dash86-server] {self.address_string()} - {fmt % args}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Live HTTP /metrics telemetry server for ELKS dash86.")
    ap.add_argument("--bind", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8080, help="TCP port (default: 8080)")
    ap.add_argument("--msg", default="SERIAL-NAT OK", help="Status banner text shown on dash86")
    ns = ap.parse_args()
    MetricsHandler.link_msg = ns.msg[:18]
    srv = http.server.ThreadingHTTPServer((ns.bind, ns.port), MetricsHandler)
    print(f"dash86 telemetry server listening on http://{ns.bind}:{ns.port}/metrics", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
