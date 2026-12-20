#!/usr/bin/env python3
"""YadoOS installer test.

Boots the starter image with a blank 8 GiB second disk, installs
onto it via the Web GUI (boot disk excluded, double confirmation),
shuts down, then boots the installed disk alone and verifies the
Web GUI + API come up with migrated data.

Usage: python3 scripts/test-installer.py [image]
"""

import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "test_yadoos", Path(__file__).resolve().parent / "test-yadoos.py"
)
T = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(T)
Client, check, csrf_of, find_qemu, flash_of, wait_for = (
    T.Client, T.check, T.csrf_of, T.find_qemu, T.flash_of, T.wait_for,
)

ROOT = Path(__file__).resolve().parent.parent


def boot(disk, extra_disks, work, tag):
    ovmf_dirs = [Path("/usr/share/OVMF"), Path.home() / "workspace/.tools-root/usr/share/OVMF"]
    ovmf_code = next(
        (d / "OVMF_CODE_4M.fd" for d in ovmf_dirs if (d / "OVMF_CODE_4M.fd").exists()),
        ovmf_dirs[0] / "OVMF_CODE_4M.fd",
    )
    vars_file = work / f"OVMF_VARS-{tag}.fd"
    shutil.copy2(ovmf_code.parent / "OVMF_VARS_4M.fd", vars_file)
    serial_log = work / f"serial-{tag}.log"
    args = [
        find_qemu(),
        "-machine", "pc", "-m", "2048", "-smp", "2",
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive", f"if=pflash,format=raw,file={vars_file}",
        "-drive", f"file={disk},format=raw,if=virtio",
    ]
    for extra in extra_disks:
        args += ["-drive", f"file={extra},format=raw,if=virtio"]
    args += [
        "-netdev",
        f"user,id=net0,hostfwd=tcp::{T.HTTPS_PORT}-:8443,hostfwd=tcp::{T.WEB_PORT}-:8080",
        "-device", "virtio-net-pci,netdev=net0",
        "-device", "virtio-rng-pci",
        "-vga", "std",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-tablet,bus=xhci.0",
        "-device", "usb-kbd,bus=xhci.0",
        "-serial", f"file:{serial_log}",
        "-display", "none",
    ]
    import os as _os
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=open(work / f"qemu-stderr-{tag}.log", "wb"), env={**_os.environ, "QEMU_MODULE_DIR": str(Path.home() / "workspace/.tools-root/usr/lib/x86_64-linux-gnu/qemu")})
    return proc, serial_log


def wait_login(serial_log, client, timeout=300):
    def pin():
        return T.TEST_PIN

    def try_login():
        p = pin()
        if not p:
            return False
        status, _h, _b = client.post_form("/login", {"pin": p})
        return status == 303 and bool(client.cookie)

    return bool(wait_for(try_login, timeout, "login"))


def main():
    image = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build/yadoos-v0.10.0.img"
    work = Path(tempfile.mkdtemp(prefix="yadoos-inst-", dir=ROOT / "build"))
    boot_disk = work / "boot.img"
    subprocess.run(["cp", "--sparse=always", str(image), str(boot_disk)], check=True)
    T.inject_test_pin(boot_disk)
    target = work / "target.img"
    with open(target, "wb") as f:
        f.truncate(8 * 1024 * 1024 * 1024)
    print(f"installer test: work={work}", flush=True)
    client = Client()
    proc, serial = boot(boot_disk, [target], work, "install")
    try:
        check("boot from starter image", wait_login(serial, client))
        status, _h, html = client.get("/host")
        check("host page lists target disk", "/dev/vdb" in html)
        check("boot disk blocked", "起動ディスク" in html or "マウント中" in html)
        csrf = csrf_of(html)
        # Without confirmation it must refuse.
        status, headers, _ = client.post_form("/installer/start", {
            "csrf": csrf, "disk": "vdb", "migrate": "on",
        })
        ok, msg = flash_of(headers)
        check("installer refuses without double confirmation", not ok, msg)
        status, headers, _ = client.post_form("/installer/start", {
            "csrf": csrf, "disk": "vdb", "migrate": "on", "ack": "on",
            "confirm": "INSTALL",
        })
        ok, msg = flash_of(headers)
        check("installer starts with confirmation", ok, msg)

        def done():
            _s, _h, page = client.get("/host")
            if "インストール完了" in page:
                return page
            if "インストール失敗" in page:
                return page
            return None

        page = wait_for(done, 600, "install completion")
        check("install completes", bool(page) and "インストール完了" in page)
        csrf = csrf_of(client.get("/host")[2])
        client.post_form("/host/power", {"csrf": csrf, "action": "shutdown", "confirm": "POWER"})
        try:
            proc.wait(timeout=120)
            check("shutdown after install", True)
        except subprocess.TimeoutExpired:
            check("shutdown after install", False, "timeout")
            proc.kill()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    # Boot the installed disk alone. The installer strips
    # yadoos.testpin from the installed entry (by design), so
    # re-inject it into the test copy only.
    T.inject_test_pin(target)
    client2 = Client()
    proc2, serial2 = boot(target, [], work, "installed")
    try:
        check("installed disk boots alone", wait_login(serial2, client2))
        status, _h, data = client2.request("GET", "/api/status")
        check("installed system API ok", status == 200 and b'"slot":"a"' in data,
              data[:160].decode(errors="replace"))
        csrf = csrf_of(client2.get("/host")[2])
        client2.post_form("/host/power", {"csrf": csrf, "action": "shutdown", "confirm": "POWER"})
        try:
            proc2.wait(timeout=120)
            check("installed system shutdown", True)
        except subprocess.TimeoutExpired:
            check("installed system shutdown", False, "timeout")
            proc2.kill()
    finally:
        if proc2.poll() is None:
            proc2.kill()
            proc2.wait()

    print(f"\n{T.checks - len(T.failures)}/{T.checks} checks passed")
    if T.failures:
        print("FAILURES:", ", ".join(T.failures))
        sys.exit(1)


if __name__ == "__main__":
    main()
