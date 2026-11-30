#!/usr/bin/env python3
"""Boots the official OpenWrt image for one CPU in QEMU, then installs and runs netprobe on
it through the serial console. The router gets its WAN address by DHCP from QEMU's user
network, as from an ISP, and fetches the binary from a web server on the host.

    python3 ci/openwrt-vm.py download --arch mips --version 24.10.8 --images images
    python3 ci/openwrt-vm.py test --arch mips --version 24.10.8 --images images --binary netprobe

Used by .github/workflows/router.yml. Needs only Python 3 and QEMU.
"""

import argparse
import functools
import gzip
import hashlib
import http.server
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

DOWNLOADS = "https://downloads.openwrt.org/releases/{version}/targets/{target}/"

# arch: (OpenWrt target, kernel image without the "openwrt-<version>-" prefix, QEMU, network card)
ARCHES = {
    "mips": ("malta/be", "malta-be-vmlinux-initramfs.elf", ["qemu-system-mips", "-M", "malta"], "pcnet"),
    "mipsel": ("malta/le", "malta-le-vmlinux-initramfs.elf", ["qemu-system-mipsel", "-M", "malta"], "pcnet"),
    "mips64": ("malta/be64", "malta-be64-vmlinux-initramfs.elf",
               ["qemu-system-mips64", "-M", "malta", "-cpu", "MIPS64R2-generic"], "pcnet"),
    "armv7": ("armsr/armv7", "armsr-armv7-generic-initramfs-kernel.bin",
              ["qemu-system-arm", "-M", "virt,highmem=off", "-cpu", "cortex-a15"], "virtio-net-pci"),
    "aarch64": ("armsr/armv8", "armsr-armv8-generic-initramfs-kernel.bin",
                ["qemu-system-aarch64", "-M", "virt", "-cpu", "cortex-a53"], "virtio-net-pci"),
    # x86 has no initramfs image: the kernel boots the ext4 root file system from a disk
    "x86_64": ("x86/64", "x86-64-generic-kernel.bin", ["qemu-system-x86_64"], "e1000"),
}
X86_ROOTFS = "x86-64-generic-ext4-rootfs.img.gz"

BOOT_TIMEOUT = 600  # mips64 is slow under emulation


def files_for(arch):
    target, kernel, _, _ = ARCHES[arch]
    return target, [kernel] + ([X86_ROOTFS] if arch == "x86_64" else [])


def download(args):
    target, names = files_for(args.arch)
    base = DOWNLOADS.format(version=args.version, target=target)
    os.makedirs(args.images, exist_ok=True)
    sums = {}
    with urllib.request.urlopen(base + "sha256sums", timeout=60) as r:
        for line in r.read().decode().splitlines():
            digest, _, name = line.partition(" ")
            sums[name.lstrip("*")] = digest
    for short in names:
        name = f"openwrt-{args.version}-{short}"
        path = os.path.join(args.images, name)
        if not os.path.exists(path) or sha256(path) != sums[name]:
            print(f"downloading {base}{name}", flush=True)
            with urllib.request.urlopen(base + name, timeout=300) as r, open(path + ".part", "wb") as f:
                shutil.copyfileobj(r, f)
            os.replace(path + ".part", path)
        if sha256(path) != sums[name]:
            sys.exit(f"{name}: checksum does not match {base}sha256sums")
        print(f"{name}: checksum ok", flush=True)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Console:
    """The router's serial console: everything it prints is echoed to this script's output."""

    def __init__(self, cmd):
        print("$ " + " ".join(cmd), flush=True)
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.buf = b""
        self.pos = 0
        self.lock = threading.Lock()
        self.ids = itertools.count(1)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        while chunk := os.read(self.proc.stdout.fileno(), 4096):
            sys.stdout.write(chunk.decode("utf-8", "replace"))
            sys.stdout.flush()
            with self.lock:
                self.buf += chunk

    def expect(self, pattern, timeout):
        rx = re.compile(pattern.encode())
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                m = rx.search(self.buf, self.pos)
                if m:
                    self.pos = m.end()
                    return m
            if self.proc.poll() is not None:
                raise RuntimeError("QEMU stopped")
            time.sleep(0.2)
        raise TimeoutError(f"nothing matched {pattern!r} within {timeout} s")

    def send(self, text):
        self.proc.stdin.write(text.encode())
        self.proc.stdin.flush()

    def run(self, cmd, timeout=180, ok=True):
        """Runs a shell command and returns (exit code, output). The markers are computed by
        the shell, so the echo of the typed line can never match them."""
        n = next(self.ids)
        self.send(f"echo __BEGIN$(({n}+0))__; {cmd}; echo __END$(({n}+0))__ $?\n")
        self.expect(rf"__BEGIN{n}__\r?\n", timeout)
        start = self.pos
        m = self.expect(rf"__END{n}__ (\d+)", timeout)
        with self.lock:
            out = self.buf[start:m.start()].decode("utf-8", "replace").replace("\r", "")
        code = int(m.group(1))
        if ok and code != 0:
            raise RuntimeError(f"`{cmd}` failed with exit code {code}")
        return code, out


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print(f"\n[ok] {message}", flush=True)


def run_json(con, cmd, timeout=180):
    """Runs a netprobe command and parses its JSON; its log lines (stderr) are kept apart
    and shown only if something goes wrong."""
    code, out = con.run(f"{cmd} 2>/tmp/stderr", timeout, ok=False)
    try:
        if code != 0:
            raise RuntimeError(f"`{cmd}` failed with exit code {code}")
        return json.loads(out)
    except Exception:
        con.run("cat /tmp/stderr")
        raise


def serve(directory):
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=directory)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


def test(args):
    target, names = files_for(args.arch)
    _, _, qemu, nic = ARCHES[args.arch]
    work = tempfile.mkdtemp()
    shutil.copy(args.binary, os.path.join(work, "netprobe"))
    port = serve(work)

    kernel = os.path.join(args.images, f"openwrt-{args.version}-{names[0]}")
    # eth0 is the LAN (cut off), eth1 the WAN: DHCP, DNS and internet through QEMU
    # -vga none: a router has no display, and the malta board's graphics card needs a ROM of its own
    cmd = qemu + ["-m", "256", "-nographic", "-vga", "none", "-no-reboot", "-kernel", kernel,
                  "-nic", f"user,model={nic},restrict=on", "-nic", f"user,model={nic}"]
    if args.arch == "x86_64":
        rootfs = os.path.join(work, "rootfs.img")
        with gzip.open(os.path.join(args.images, f"openwrt-{args.version}-{X86_ROOTFS}")) as src, open(rootfs, "wb") as dst:
            shutil.copyfileobj(src, dst)
        cmd += ["-drive", f"file={rootfs},format=raw,if=ide",
                "-append", "root=/dev/sda rootfstype=ext4 rootwait console=ttyS0 noinitrd"]

    con = Console(cmd)
    try:
        con.expect(r"Please press Enter to activate this console", BOOT_TIMEOUT)
        time.sleep(3)
        con.send("\n")
        # the shell is there before the boot has finished: the host name may still be "(none)"
        con.expect(r"root@[^\s:]+:[^\s#]*#", 60)
        con.run("dmesg -n 1")  # keep kernel messages off the console
        code, _ = con.run("for i in $(seq 180); do [ -s /etc/config/network ] && "
                          "ubus list network.interface.lan >/dev/null 2>&1 && break; sleep 1; done; "
                          "ubus list network.interface.lan", timeout=300, ok=False)
        check(code == 0, f"OpenWrt {args.version} booted on {args.arch}")

        # the WAN: OpenWrt's board files do not always give eth1 one on these virtual boards
        con.run("uci -q get network.wan >/dev/null || { uci set network.wan=interface; "
                "uci set network.wan.device=eth1; uci set network.wan.proto=dhcp; uci commit network; "
                "/etc/init.d/network restart; }")
        con.run("for i in $(seq 90); do awk '$2==\"00000000\"' /proc/net/route | grep -q . && break; sleep 1; done; "
                "cat /proc/net/route; cat /tmp/resolv.conf.d/resolv.conf.auto")

        con.run(f"wget -q -O /tmp/netprobe http://10.0.2.2:{port}/netprobe && chmod +x /tmp/netprobe")
        _, out = con.run("/tmp/netprobe --version")
        check("netprobe" in out, f"the {args.arch} binary runs on OpenWrt {args.version}")

        net = run_json(con, "/tmp/netprobe status --json")["network"]
        check(net["gateway"] == "10.0.2.2" and net["interface"] not in (None, "br-lan"),
              f"default route found: {net['interface']} via {net['gateway']}")
        check(net["link"] == "ethernet", f"WAN link type: {net['link']}")

        con.run("printf '[latency]\\ncount = 10\\nspacing_ms = 100\\ntargets = [\"gateway\", \"1.1.1.1\", \"8.8.8.8\"]\\n' > /tmp/t.toml")
        records = run_json(con, "/tmp/netprobe once --probes latency,dns --json --config /tmp/t.toml", timeout=300)
        latency = {r["target"]: r for r in records if r["probe"] == "latency"}
        check(set(latency) == {"gateway", "1.1.1.1", "8.8.8.8"}, f"pinged {sorted(latency)}")
        check(all(r.get("iface", {}).get("kind") == "wan" for r in records), "records say they come from a router (iface.kind = wan)")
        check(all(r["platform"].startswith(f"openwrt-{args.version}/") for r in records), f"platform: {records[0]['platform']}")
        # QEMU answers pings to the gateway itself
        _, groups = con.run("cat /proc/sys/net/ipv4/ping_group_range")
        groups = " ".join(groups.split())
        gw = latency["gateway"]
        check(gw["method"] == "icmp" and gw["received"] > 0,
              f"ICMP works: gateway {gw['received']}/{gw['sent']} (ping_group_range: {groups})")
        con.run("echo '1 0' > /proc/sys/net/ipv4/ping_group_range")  # no ping sockets for anyone
        raw = run_json(con, "/tmp/netprobe once --probes latency --json --config /tmp/t.toml", timeout=300)
        gw = next(r for r in raw if r["target"] == "gateway")
        check(gw["method"] == "icmp" and gw["received"] > 0, f"without ping sockets, root pings with a raw socket: {gw['received']}/{gw['sent']}")
        con.run(f"echo '{groups}' > /proc/sys/net/ipv4/ping_group_range")
        # ICMP to the internet may be blocked on the CI machine; TCP timing is the fallback
        reached = [f"{t} by {latency[t]['method']}" for t in ("1.1.1.1", "8.8.8.8") if latency[t]["received"] > 0]
        check(reached, f"internet reached: {', '.join(reached)}")
        resolvers = [r["target"] for r in records if r["probe"] == "dns" and r["target"] != "system"]
        check(resolvers, f"the ISP's resolvers were read from resolv.conf.auto: {resolvers}")

        _, out = con.run("/tmp/netprobe install")
        check("installed" in out, "netprobe install set up the procd service")
        con.run("sleep 60", timeout=120)
        service = run_json(con, "netprobe status --json")["service"]
        check(service.startswith("running"), f"service: {service}")
        probes = {r["probe"] for r in run_json(con, "netprobe history --since 1h --limit 500 --json")}
        check({"latency", "heartbeat"} <= probes, f"the service stored measurements: {sorted(probes)}")
        con.run("logread -e netprobe | tail -n 8")

        con.run("/etc/init.d/netprobe restart; sleep 5")
        check(run_json(con, "netprobe status --json")["service"].startswith("running"), "the service restarts")

        con.run("netprobe uninstall --purge")
        con.run("[ ! -e /usr/bin/netprobe ] && [ ! -e /etc/netprobe ] && [ ! -e /etc/init.d/netprobe ]")
        check(True, "netprobe uninstall --purge removed everything")
        print(f"\nOpenWrt {args.version} on {args.arch}: all checks passed", flush=True)
    finally:
        try:
            con.send("poweroff\n")
            con.proc.wait(timeout=30)
        except (OSError, subprocess.TimeoutExpired):  # QEMU has stopped already, or hangs
            con.proc.kill()
        shutil.rmtree(work, ignore_errors=True)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("action", choices=["download", "test"])
    p.add_argument("--arch", required=True, choices=sorted(ARCHES))
    p.add_argument("--version", required=True)
    p.add_argument("--images", required=True)
    p.add_argument("--binary")
    args = p.parse_args()
    if args.action == "download":
        download(args)
    else:
        if not args.binary:
            p.error("test needs --binary")
        test(args)


if __name__ == "__main__":
    main()
