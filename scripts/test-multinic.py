#!/usr/bin/env python3
"""Multi-NIC stale-IP regression (v0.5.3).

Two virtio NICs on separate QEMU user nets (same 10.0.2.0/24).
Boot with both up (host DHCPs on eth0), then set_link eth0 off:
the watcher must clear eth0's address/routes, DHCP on eth1, and
the Web GUI must answer via eth1's hostfwd. Then set_link eth0
back on and confirm exactly one interface holds an address.
"""
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "test_yadoos", Path(__file__).resolve().parent / "test-yadoos.py")
T = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(T)
check, find_qemu, wait_for = T.check, T.find_qemu, T.wait_for
ROOT = Path(__file__).resolve().parent.parent
P0, P1 = 18453, 18454


def monitor_cmd(sock_path, cmd):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect(str(sock_path))
        s.recv(4096)
        s.sendall((cmd + "\n").encode())
        time.sleep(0.5)
        try:
            return s.recv(4096).decode(errors="replace")
        except socket.timeout:
            return ""


def main():
    image = ROOT.parent / "yadoos-v0.10.0.img"
    assert image.exists(), image
    ovmf_dirs = [Path("/usr/share/OVMF"),
                 Path.home() / "workspace/.tools-root/usr/share/OVMF"]
    ovmf_code = next(d / "OVMF_CODE_4M.fd" for d in ovmf_dirs
                     if (d / "OVMF_CODE_4M.fd").exists())
    work = Path(tempfile.mkdtemp(prefix="yado-mnic-", dir=ROOT / "build"))
    disk = work / "disk.img"
    subprocess.run(["cp", "--sparse=always", str(image), str(disk)], check=True)
    T.inject_test_pin(disk)
    vars_file = work / "OVMF_VARS.fd"
    shutil.copy2(ovmf_code.parent / "OVMF_VARS_4M.fd", vars_file)
    serial_log = work / "serial.log"
    monitor = work / "monitor.sock"
    qemu = subprocess.Popen(
        [find_qemu(), "-machine", "pc", "-m", "2048", "-smp", "2",
         "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
         "-drive", f"if=pflash,format=raw,file={vars_file}",
         "-drive", f"file={disk},format=raw,if=virtio",
         "-netdev", f"user,id=net0,hostfwd=tcp::{P0}-:8443",
         "-device", "virtio-net-pci,netdev=net0,id=nic0",
         "-netdev", f"user,id=net1,hostfwd=tcp::{P1}-:8443",
         "-device", "virtio-net-pci,netdev=net1,id=nic1",
         "-device", "virtio-rng-pci", "-vga", "std",
         "-device", "qemu-xhci,id=xhci",
         "-device", "usb-tablet,bus=xhci.0", "-device", "usb-kbd,bus=xhci.0",
         "-serial", f"file:{serial_log}",
         "-monitor", f"unix:{monitor},server,nowait",
         "-display", "none"],
        stdout=subprocess.DEVNULL,
        stderr=open(work / "qemu-stderr.log", "wb"),
        env={**os.environ, "QEMU_MODULE_DIR": str(
            Path.home() / "workspace/.tools-root/usr/lib/x86_64-linux-gnu/qemu")})

    def serial():
        return serial_log.read_text(errors="replace") if serial_log.exists() else ""

    def client_on(port):
        c = T.Client()
        c.__class__  # noqa
        orig = T.HTTPS_PORT
        return c, orig

    import http.client
    import ssl
    ctx = ssl._create_unverified_context()

    def https_get(port, path, cookie=""):
        conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=15, context=ctx)
        headers = {"Cookie": cookie} if cookie else {}
        conn.request("GET", path, headers=headers)
        r = conn.getresponse()
        body = r.read()
        conn.close()
        return r.status, body

    def login(port):
        conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=15, context=ctx)
        conn.request("POST", "/login", body=f"pin={T.TEST_PIN}",
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        r = conn.getresponse()
        r.read()
        cookie = r.getheader("Set-Cookie", "").split(";")[0]
        conn.close()
        return cookie if r.status == 303 and cookie else ""

    def host_page(port):
        cookie = login(port)
        if not cookie:
            return ""
        status, body = https_get(port, "/host", cookie)
        return body.decode(errors="replace") if status == 200 else ""

    try:
        check("boots with two NICs",
              bool(wait_for(lambda: "ready: web GUI" in serial(), 300, "boot")))
        check("Web GUI via eth0 hostfwd",
              bool(wait_for(lambda: bool(host_page(P0)), 120, "gui eth0")))
        page = host_page(P0)
        check("eth0 holds DHCP address", "eth0" in page and "10.0.2.15" in page)
        # Kill eth0 link: stale IP must be cleared, eth1 takes over.
        monitor_cmd(monitor, "set_link nic0 off")
        check("watcher logs stale cleanup or active switch",
              bool(wait_for(lambda: ("古いIP" in serial() or "アクティブインターフェース: eth1" in serial()
                                     or "eth1 でDHCP取得" in serial()), 120, "reconcile")))
        check("Web GUI via eth1 hostfwd after eth0 link down",
              bool(wait_for(lambda: bool(host_page(P1)), 120, "gui eth1")))
        page = host_page(P1)
        check("host page shows eth1 active address",
              "eth1" in page and "10.0.2.15" in page)
        # eth0 row must no longer carry the stale address: the page
        # lists each iface; count occurrences of the address - the
        # header IP + eth1 row only (<=3 incl. Web GUI URL lines).
        import re as _re
        rows = _re.findall(r"<tr><td>(eth\d)</td>(.*?)</tr>", page)
        rowmap = dict(rows)
        check("stale eth0 address gone from host page",
              "10.0.2.15" not in rowmap.get("eth0", "MISSING")
              and "10.0.2.15" in rowmap.get("eth1", ""),
              f"rows={rowmap}")
        monitor_cmd(monitor, "set_link nic0 on")
        time.sleep(8)
        page = host_page(P1) or host_page(P0)
        check("still reachable after eth0 link returns", bool(page))
        import re as _re
        rows = dict(_re.findall(r"<tr><td>(eth\d)</td>(.*?)</tr>", page))
        holders = [n for n, r in rows.items() if "10.0.2.15" in r]
        check("exactly one active address after link return",
              len(holders) == 1, f"holders={holders}")
    finally:
        qemu.terminate()
        try:
            qemu.wait(timeout=10)
        except subprocess.TimeoutExpired:
            qemu.kill()
    print(f"multinic: {T.checks - len(T.failures)}/{T.checks} passed")
    return 1 if T.failures else 0


if __name__ == "__main__":
    sys.exit(main())
