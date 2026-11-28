#!/usr/bin/env python3
"""
prep_elks.py - Reproducible ELKS Linux-8086 floppy image customizer for IBM PS/2 Model 25.

Copies an official ELKS FAT floppy image (e.g. fd1440-fat.img) without modifying the
source image, and patches:
  - /bootopts            (LOCALIP, GATEWAY, NETMASK, dmesg=1, optional serial console)
  - /etc/net.cfg         (baud, device=/dev/ttyS0, link, netstart="telnetd httpd ftpd")
  - /etc/inittab         (default runlevel 5, tty1..tty3 enabled, tty4 disabled, ttyS0 free)
  - /etc/rc.sys          (starts `net start slip` on boot when --slip is enabled)
  - /var/www/index.html  (retro IBM PS/2 Model 25 + ELKS welcome page)

Requires mtools (mcopy, mtype) on PATH or in /opt/homebrew/bin.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

BOOTOPTS_MAX_BYTES = 1023


def find_mtool(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    for prefix in ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"):
        cand = Path(prefix) / name
        if cand.is_file():
            return str(cand)
    raise FileNotFoundError(f"Required mtools binary '{name}' not found on PATH")


def read_fat_text(mtype_bin: str, image: Path, fat_path: str) -> str:
    res = subprocess.run(
        [mtype_bin, "-i", str(image), f"::{fat_path}"],
        check=True,
        capture_output=True,
    )
    return res.stdout.decode("latin-1").replace("\r\n", "\n")


def write_fat_text(mcopy_bin: str, image: Path, fat_path: str, content: str) -> None:
    data = content.replace("\r\n", "\n").encode("latin-1")
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(data)
        tmp_path = Path(tf.name)
    try:
        subprocess.run(
            [mcopy_bin, "-o", "-i", str(image), str(tmp_path), f"::{fat_path}"],
            check=True,
            capture_output=True,
        )
    finally:
        tmp_path.unlink(missing_ok=True)


def set_or_append_line(
    lines: list[str],
    pattern: str,
    replacement: str | None,
    *,
    comment_prefix: str = "#",
) -> list[str]:
    """Replace the first line matching `pattern` (active or commented).

    If `replacement` is None, comment out any active matching line instead.
    If no line matches and `replacement` is not None, append `replacement`.
    """
    rx = re.compile(pattern)
    out: list[str] = []
    replaced = False
    for line in lines:
        if rx.match(line):
            if replacement is None:
                stripped = line.lstrip()
                if stripped.startswith(comment_prefix):
                    out.append(line)
                else:
                    out.append(f"{comment_prefix}{stripped}")
                replaced = True
            elif not replaced:
                out.append(replacement)
                replaced = True
            else:
                # Comment out duplicate matching keys so only one value is active
                stripped = line.lstrip()
                out.append(line if stripped.startswith(comment_prefix) else f"{comment_prefix}{stripped}")
        else:
            out.append(line)
    if replacement is not None and not replaced:
        out.append(replacement)
    return out


def zero_fat12_file_slack(image: Path, short_name_11: bytes) -> None:
    """Zero unused slack bytes in the last cluster of a root-dir file on FAT12.

    The ELKS FAT12 bootloader reads full 512-byte sectors of /bootopts without
    truncating at the FAT directory entry's file size. Because `mcopy -o` does
    not clear old tail bytes when overwriting with a shorter file, stale text
    (e.g. `ne\\n` from `#DEBUG_PORT=none\\n`) can leak into ELKS boot options
    and cause /bin/init to skip /etc/rc.sys.
    """
    data = bytearray(image.read_bytes())
    bps = int.from_bytes(data[11:13], "little")
    spc = data[13]
    rsvd = int.from_bytes(data[14:16], "little")
    nfats = data[16]
    root_ent = int.from_bytes(data[17:19], "little")
    spf = int.from_bytes(data[22:24], "little")
    if bps != 512 or spc == 0 or spf == 0:
        return

    fat_off = rsvd * bps
    root_off = (rsvd + nfats * spf) * bps
    root_bytes = root_ent * 32
    data_off = root_off + root_bytes
    cluster_bytes = spc * bps

    for off in range(root_off, root_off + root_bytes, 32):
        ent = data[off : off + 32]
        if ent[:11] != short_name_11:
            continue
        clus = int.from_bytes(ent[26:28], "little")
        size = int.from_bytes(ent[28:32], "little")
        clusters: list[int] = []
        c = clus
        while 2 <= c < 0xFF8 and len(clusters) < 64:
            clusters.append(c)
            fo = fat_off + (c * 3) // 2
            val = int.from_bytes(data[fo : fo + 2], "little")
            c = (val >> 4) if (c & 1) else (val & 0xFFF)
        if not clusters:
            return
        total_alloc = len(clusters) * cluster_bytes
        if size < total_alloc:
            # Zero every byte from `size` up to the end of the allocated chain
            for idx, cl in enumerate(clusters):
                cl_start = idx * cluster_bytes
                cl_end = cl_start + cluster_bytes
                if cl_end <= size:
                    continue
                z_start = max(size, cl_start) - cl_start
                disk_pos = data_off + (cl - 2) * cluster_bytes + z_start
                z_len = cluster_bytes - z_start
                data[disk_pos : disk_pos + z_len] = b"\x00" * z_len
            image.write_bytes(data)
        return


def patch_bootopts(
    text: str,
    *,
    local_ip: str,
    gateway: str,
    netmask: str,
    slip: bool,
    serial_console: bool,
    baud: int,
) -> str:
    lines = text.splitlines()
    lines = set_or_append_line(lines, r"^#?\s*LOCALIP=", f"LOCALIP={local_ip}")
    lines = set_or_append_line(lines, r"^#?\s*GATEWAY=", f"GATEWAY={gateway}")
    lines = set_or_append_line(lines, r"^#?\s*NETMASK=", f"NETMASK={netmask}")
    if slip:
        lines = set_or_append_line(lines, r"^#?\s*DNSIP=", f"DNSIP={gateway}")
    else:
        lines = set_or_append_line(lines, r"^#?\s*DNSIP=", None)
    lines = set_or_append_line(lines, r"^#?\s*dmesg=", "dmesg=1")

    # Keep `#net=...` commented out in /bootopts and start SLIP directly from
    # /etc/rc.sys (when --slip is enabled) using /etc/net.cfg settings.
    lines = set_or_append_line(lines, r"^#?\s*net=", None)

    if serial_console:
        lines = set_or_append_line(lines, r"^#?\s*console=", f"console=ttyS0,{baud}")
    else:
        lines = set_or_append_line(lines, r"^#?\s*console=", None)

    result = "\n".join(lines) + "\n"
    encoded = result.encode("latin-1")
    if len(encoded) > BOOTOPTS_MAX_BYTES:
        raise ValueError(
            f"Patched /bootopts is {len(encoded)} bytes, exceeding ELKS {BOOTOPTS_MAX_BYTES}-byte limit"
        )
    return result


def patch_net_cfg(text: str, *, baud: int, slip: bool) -> str:
    lines = text.splitlines()
    if slip:
        lines = set_or_append_line(lines, r"^#?\s*link=", "link=slip")
    lines = set_or_append_line(lines, r"^#?\s*device=", "device=/dev/ttyS0")
    lines = set_or_append_line(lines, r"^#?\s*baud=", f"baud={baud}")
    lines = set_or_append_line(lines, r"^#?\s*netstart=", 'netstart="telnetd httpd ftpd"')
    return "\n".join(lines) + "\n"


def patch_inittab(text: str, *, runlevel: int) -> str:
    lines = text.splitlines()
    lines = set_or_append_line(
        lines,
        r"^\s*id:\d+:initdefault:",
        f"id:{runlevel}:initdefault:",
    )
    # Official ELKS fd1440-fat.img ships 3 virtual consoles (tty1..tty3); leaving
    # tty4 enabled in runlevel 5/6 causes init to respawn getty in a tight loop.
    lines = set_or_append_line(lines, r"^#?\s*t4:.*:/bin/getty\s+/dev/tty4", None)
    return "\n".join(lines) + "\n"


def patch_rc_sys(text: str, *, slip: bool) -> str:
    if not slip:
        return text
    if "net start slip" in text:
        return text
    target = 'if test "$net" != ""; then\n\tnet start $net\nfi'
    replacement = (
        'if test "$net" != ""; then\n'
        '\tnet start $net\n'
        'else\n'
        '\tnet start slip\n'
        'fi'
    )
    if target in text:
        return text.replace(target, replacement, 1)
    return text.rstrip("\n") + "\nnet start slip\n"


def render_index_html(*, local_ip: str, baud: int, slip: bool) -> str:
    link_desc = f"COM1 SLIP @ {baud} bps ({local_ip})" if slip else f"ELKS TCP/IP ({local_ip})"
    return (
        "<HTML>\n"
        "<HEAD>\n"
        "<TITLE>IBM PS/2 Model 25 - ELKS Linux-8086</TITLE>\n"
        "</HEAD>\n"
        '<BODY bgcolor="#000080" text="#ffffff" link="#00ffff" vlink="#ffff00">\n'
        "<CENTER>\n"
        "<HR>\n"
        "<H1>IBM Personal System/2 Model 25</H1>\n"
        "<H2>ELKS &mdash; Embeddable Linux Kernel Subset (Linux-8086)</H2>\n"
        "<HR>\n"
        '<TABLE border="1" cellpadding="6" cellspacing="0" bgcolor="#000040">\n'
        "<TR><TH align=\"left\">Machine</TH><TD>IBM PS/2 Model 25 (8525-004, 1987)</TD></TR>\n"
        "<TR><TH align=\"left\">Processor</TH><TD>Intel 8086 @ 8 MHz &middot; 640 KB RAM</TD></TR>\n"
        "<TR><TH align=\"left\">Graphics</TH><TD>IBM MCGA (Multi-Color Graphics Array)</TD></TR>\n"
        "<TR><TH align=\"left\">Boot Path</TH><TD>IMGBOOT HDD-backed virtual floppy (A:)</TD></TR>\n"
        f"<TR><TH align=\"left\">Network</TH><TD>{link_desc}</TD></TR>\n"
        "</TABLE>\n"
        "<P>Served live by ELKS <TT>httpd</TT> on 16-bit real-mode 8086 hardware.</P>\n"
        '<P><A href="https://github.com/ghaerr/elks">ELKS Project on GitHub</A></P>\n'
        "</CENTER>\n"
        "</BODY>\n"
        "</HTML>\n"
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Customize an official ELKS FAT floppy image for IBM PS/2 Model 25.",
    )
    p.add_argument("--input", required=True, type=Path, help="Input ELKS FAT floppy image (never modified)")
    p.add_argument("--output", required=True, type=Path, help="Output customized image path")
    p.add_argument("--baud", type=int, default=38400, help="COM1 serial / SLIP baud rate (default: 38400)")
    p.add_argument("--local-ip", default="10.0.2.15", help="Static ELKS IP address (default: 10.0.2.15)")
    p.add_argument("--gateway", default="10.0.2.2", help="Gateway / host SLIP peer IP (default: 10.0.2.2)")
    p.add_argument("--netmask", default="255.255.255.0", help="IP netmask (default: 255.255.255.0)")
    p.add_argument(
        "--runlevel",
        type=int,
        default=5,
        choices=range(1, 7),
        help="Default init runlevel (default: 5 = local virtual consoles, ttyS0 free for SLIP)",
    )
    slip_grp = p.add_mutually_exclusive_group()
    slip_grp.add_argument("--slip", dest="slip", action="store_true", help="Enable SLIP networking in /bootopts (default)")
    slip_grp.add_argument("--no-slip", dest="slip", action="store_false", help="Disable SLIP auto-start in /bootopts")
    p.set_defaults(slip=True)
    p.add_argument(
        "--serial-console",
        action="store_true",
        default=False,
        help="Enable kernel serial console on ttyS0 in /bootopts",
    )
    p.add_argument(
        "--web",
        type=Path,
        default=None,
        help="Optional ELKS a.out/NE binary for web86 to install as /bin/web",
    )
    p.add_argument(
        "--trim-demos",
        action="store_true",
        default=False,
        help="Remove optional ELKS games/demos from /bin to free ~350 KB on a 1.44 MB floppy",
    )
    p.add_argument(
        "--install",
        action="append",
        default=[],
        metavar="LOCAL:/DEST",
        help="Copy extra host file LOCAL into image path /DEST (repeatable)",
    )
    return p.parse_args(argv)


OPTIONAL_ELKS_DEMOS = (
    "/bin/digger",
    "/bin/advent",
    "/bin/invaders",
    "/bin/nano-x",
    "/bin/nxcalc",
    "/bin/nxterm",
    "/bin/nxtetris",
    "/bin/nxclock",
    "/bin/nxstart",
    "/bin/paint",
    "/bin/ttypong",
    "/bin/tetris",
    "/bin/sl",
    "/bin/basic",
    "/bin/test_libc",
    "/bin/kilo",
    "/bin/edit",
    "/bin/ttyclock",
    "/bin/fm",
    "/bin/sash",
    "/bin/bc",
    "/bin/tinyirc",
    "/bin/disasm",
    "/bin/matrix",
    "/bin/play",
    "/bin/screen",
    "/bin/ekermit",
    "/bin/rhello",
)


def trim_optional_demos(image: Path) -> int:
    mdel_bin = find_mtool("mdel")
    removed = 0
    for fat_path in OPTIONAL_ELKS_DEMOS:
        res = subprocess.run(
            [mdel_bin, "-i", str(image), f"::{fat_path}"],
            capture_output=True,
        )
        if res.returncode == 0:
            removed += 1
    return removed


def write_fat_file(mcopy_bin: str, image: Path, local_path: Path, fat_path: str) -> None:
    if not local_path.is_file():
        raise FileNotFoundError(f"Install file not found: {local_path}")
    dest = fat_path if fat_path.startswith("/") else f"/{fat_path}"
    subprocess.run(
        [mcopy_bin, "-o", "-i", str(image), str(local_path), f"::{dest}"],
        check=True,
        capture_output=True,
    )


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    src = args.input.resolve()
    dst = args.output.resolve()

    if not src.is_file():
        print(f"Error: input image not found: {src}", file=sys.stderr)
        return 1
    if src == dst:
        print("Error: --output must not overwrite --input", file=sys.stderr)
        return 1

    mtype_bin = find_mtool("mtype")
    mcopy_bin = find_mtool("mcopy")

    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)

    bootopts_orig = read_fat_text(mtype_bin, dst, "/bootopts")
    net_cfg_orig = read_fat_text(mtype_bin, dst, "/etc/net.cfg")
    inittab_orig = read_fat_text(mtype_bin, dst, "/etc/inittab")
    rc_sys_orig = read_fat_text(mtype_bin, dst, "/etc/rc.sys")

    bootopts_new = patch_bootopts(
        bootopts_orig,
        local_ip=args.local_ip,
        gateway=args.gateway,
        netmask=args.netmask,
        slip=args.slip,
        serial_console=args.serial_console,
        baud=args.baud,
    )
    net_cfg_new = patch_net_cfg(net_cfg_orig, baud=args.baud, slip=args.slip)
    inittab_new = patch_inittab(inittab_orig, runlevel=args.runlevel)
    rc_sys_new = patch_rc_sys(rc_sys_orig, slip=args.slip)
    index_html_new = render_index_html(local_ip=args.local_ip, baud=args.baud, slip=args.slip)

    write_fat_text(mcopy_bin, dst, "/bootopts", bootopts_new)
    zero_fat12_file_slack(dst, b"BOOTOPTS   ")
    write_fat_text(mcopy_bin, dst, "/etc/net.cfg", net_cfg_new)
    write_fat_text(mcopy_bin, dst, "/etc/inittab", inittab_new)
    write_fat_text(mcopy_bin, dst, "/etc/rc.sys", rc_sys_new)
    write_fat_text(mcopy_bin, dst, "/var/www/index.html", index_html_new)

    if args.trim_demos:
        trimmed = trim_optional_demos(dst)
        print(f"  Trimmed demos     : removed {trimmed} optional files from /bin")

    installed: list[str] = []
    if args.web is not None:
        write_fat_file(mcopy_bin, dst, args.web.resolve(), "/bin/web")
        installed.append(f"/bin/web ({args.web.resolve().stat().st_size} B)")
    for spec in args.install:
        if ":" not in spec:
            print(f"Error: --install expects LOCAL:/DEST, got {spec!r}", file=sys.stderr)
            return 1
        local_str, dest_path = spec.rsplit(":", 1)
        local_p = Path(local_str).resolve()
        write_fat_file(mcopy_bin, dst, local_p, dest_path)
        installed.append(f"{dest_path} ({local_p.stat().st_size} B)")

    print(f"Prepared ELKS image : {dst} ({dst.stat().st_size} bytes)")
    print(f"  /bootopts         : {len(bootopts_new.encode('latin-1'))}/{BOOTOPTS_MAX_BYTES} bytes")
    print(f"  Network           : IP={args.local_ip} GW={args.gateway} MASK={args.netmask} SLIP={'on' if args.slip else 'off'}")
    print(f"  Serial / Runlevel : ttyS0 @ {args.baud} bps, runlevel={args.runlevel}, serial-console={'on' if args.serial_console else 'off'}")
    if installed:
        print(f"  Installed bins    : {', '.join(installed)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
