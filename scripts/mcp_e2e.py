#!/usr/bin/env python3
"""End-to-end test of the MCP server against the emulator.

Start the emulator first (make emu-start, then wait about 15 seconds for DOS
to boot), then run this from the project root:

    python3 scripts/mcp_e2e.py

It talks to uplink/target/release/ps2-mcp over stdio the way an MCP client
does and exercises every kind of tool, including a deliberately hung program
and a program that reprograms COM1. Exits non-zero if any check fails.
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
import time

S = tempfile.mkdtemp(prefix="ps2-e2e-")


class Mcp:
    def __init__(self, args):
        self.p = subprocess.Popen(["uplink/target/release/ps2-mcp", *args], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True)
        self.id = 0
        r = self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "drive", "version": "0"}})
        self.init = r
        self.notify("notifications/initialized")
    def notify(self, method):
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}) + "\n"); self.p.stdin.flush()
    def rpc(self, method, params=None):
        self.id += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params or {}}) + "\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        msg = json.loads(line)
        assert msg["id"] == self.id, msg
        return msg.get("result", msg.get("error"))
    def tool(self, name, save_image=None, quiet=False, **args):
        t0 = time.time()
        r = self.rpc("tools/call", {"name": name, "arguments": args})
        dt = time.time() - t0
        out = []
        for c in r["content"]:
            if c["type"] == "text":
                out.append(c["text"])
            else:
                data = base64.b64decode(c["data"])
                if save_image:
                    open(save_image, "wb").write(data)
                out.append(f"<image {c['mimeType']} {len(data)} bytes>")
        tag = "ERROR" if r.get("isError") else "ok"
        if not quiet:
            print(f"=== {name} {json.dumps(args)[:100]} [{tag}, {dt:.1f}s]")
            print("\n".join(out))
        return r.get("isError", False), "\n".join(out)
    def close(self):
        self.p.stdin.close(); self.p.wait(timeout=5)


m = Mcp(["--target", "emulator"])
checks = []
def check(name, cond, detail=""):
    checks.append(cond); print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail and not cond else ""))
e, o = m.tool("ps2_status", quiet=True); check("status reports a resident monitor", not e and "resident" in o and "waiting for console input" in o, o)
e, o = m.tool("ps2_set_clock", quiet=True); check("clock set", not e, o)
e, o = m.tool("ps2_run_command", command="VER", capture="file", quiet=True); check("captured command output", "DOS Version  3.30" in o, o)
e, o = m.tool("ps2_run_command", command="DIR \\", quiet=True); check("screen command output", "COMMAND  COM" in o, o)
src = "BITS 16\nCPU 8086\nORG 0x100\n mov dx,msg\n mov ah,9\n int 0x21\n mov ax,0x4C00\n int 0x21\nmsg: db 'regression ok',13,10,'$'\n"
e, o = m.tool("ps2_run_program", nasm_source=src, capture="file", quiet=True); check("assemble, upload, run", "regression ok" in o, o)
e, o = m.tool("ps2_put_file", local_path="build/mon25.com", dos_path="C:\\ASSIST2\\M.BIN", quiet=True); check("upload verified", not e, o)
e, o = m.tool("ps2_get_file", dos_path="C:\\ASSIST2\\M.BIN", local_path=os.path.join(S, "m.bin"), quiet=True)
check("download identical", not e and open(os.path.join(S, "m.bin"), "rb").read() == open("build/mon25.com", "rb").read(), o)
e, o = m.tool("ps2_list_dir", path="C:\\ASSIST2", quiet=True); check("directory listing with today's date", "M.BIN" in o and "2026-" in o.split("M.BIN")[1][:40], o)
e, o = m.tool("ps2_read_memory", address="F000:FFF5", length=8, quiet=True); check("memory read", "07/17/25" in o, o)
e, o = m.tool("ps2_write_memory", address="8000:0000", hex="CA FE", quiet=True)
e2, o2 = m.tool("ps2_read_memory", address="8000:0000", length=2, quiet=True); check("memory write and read back", "CA FE" in o2, o2)
e, o = m.tool("ps2_exec_code", hex="01 D8 CB", registers={"ax": 2, "bx": 40}, quiet=True); check("code execution", "AX=002A" in o, o)
e, o = m.tool("ps2_read_sectors", cylinder=0, head=0, sector=1, count=1, quiet=True); check("sector read", "55 AA" in o, o)
e, o = m.tool("ps2_run_program", nasm_source="BITS 16\nORG 0x100\n mov ax,0x13\n int 0x10\nh: jmp h\n", timeout_seconds=2, quiet=True); check("hung program detected", "still running" in o, o)
e, o = m.tool("ps2_read_screen", save_image=os.path.join(S, "screen.png"), quiet=True); check("graphics screenshot", "<image image/png" in o, o)
e, o = m.tool("ps2_abort_program", quiet=True); check("abort returns to DOS", not e and "C>" in o, o)
e, o = m.tool("ps2_run_command", command="\\MON25 /R", quiet=True); check("in-place monitor update", "replaced the running copy" in o, o)
e, o = m.tool("ps2_run_command", command="\\ASSIST2\\HELLO", quiet=True); check("survives a program that reprograms COM1", "Hello, World" in o, o)
e, o = m.tool("ps2_type", text="ECHO still here\n", quiet=True); check("typing after all that", "still here" in o, o)
e, o = m.tool("ps2_write_sectors", cylinder=0, head=0, sector=1, hex="00", quiet=True); check("raw disk write refused by default", e and "--allow-raw-disk" in o, o)
e, o = m.tool("ps2_put_file", local_path="Makefile", dos_path="C:\\CONFIG.SYS", quiet=True); check("system file overwrite refused", e and "system file" in o, o)
m.close()
print(f"{sum(checks)}/{len(checks)} checks passed")
sys.exit(0 if all(checks) else 1)
