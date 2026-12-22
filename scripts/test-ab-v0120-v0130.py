#!/usr/bin/env python3
"""A/B update proof: boot v0.12.0 image, apply v0.13.0 update.zip,
reboot into slot B and verify version 0.13.0 + ops API fields."""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "test_yadoos", Path(__file__).resolve().parent / "test-yadoos.py"
)
T = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(T)
Client, check, csrf_of, find_qemu, flash_of, wait_for = (
    T.Client, T.check, T.csrf_of, T.find_qemu, T.flash_of, T.wait_for,
)
ROOT = Path(__file__).resolve().parent.parent
HTTPS_PORT, WEB_PORT = T.HTTPS_PORT, T.WEB_PORT


def main():
    image = ROOT.parent / "yadoos-v0.12.0.img"
    update = ROOT.parent / "yadoos-v0.13.0-update.zip"
    assert image.exists() and update.exists(), (image, update)
    ovmf_dirs = [Path("/usr/share/OVMF"), Path.home() / "workspace/.tools-root/usr/share/OVMF"]
    ovmf_code = next(d / "OVMF_CODE_4M.fd" for d in ovmf_dirs if (d / "OVMF_CODE_4M.fd").exists())
    work = Path(tempfile.mkdtemp(prefix="yado-ab-", dir=ROOT / "build"))
    disk = work / "disk.img"
    subprocess.run(["cp", "--sparse=always", str(image), str(disk)], check=True)
    T.inject_test_pin(disk)
    vars_file = work / "OVMF_VARS.fd"
    shutil.copy2(ovmf_code.parent / "OVMF_VARS_4M.fd", vars_file)
    serial_log = work / "serial.log"

    def launch():
        return subprocess.Popen(
            [
                find_qemu(), "-machine", "pc",
                # Hide svm like the integration test: TCG-emulated
                # SVM lets the in-guest KVM probe pass but inner
                # guests do not actually run under it, and the
                # update upload stalls on that path.
                "-cpu", "qemu64,-svm",
                "-m", "4096", "-smp", "2",
                "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
                "-drive", f"if=pflash,format=raw,file={vars_file}",
                "-drive", f"file={disk},format=raw,if=virtio",
                "-netdev",
                f"user,id=net0,hostfwd=tcp::{HTTPS_PORT}-:8443,hostfwd=tcp::{WEB_PORT}-:8080",
                "-device", "virtio-net-pci,netdev=net0",
                "-device", "virtio-rng-pci", "-vga", "std",
                "-device", "qemu-xhci,id=xhci",
                "-device", "usb-tablet,bus=xhci.0", "-device", "usb-kbd,bus=xhci.0",
                "-serial", f"file:{serial_log}", "-display", "none",
            ],
            stdout=subprocess.DEVNULL,
            stderr=open(work / "qemu-stderr.log", "wb"),
            env={**os.environ, "QEMU_MODULE_DIR": str(Path.home() / "workspace/.tools-root/usr/lib/x86_64-linux-gnu/qemu")},
        )
    qemu = launch()
    client = Client()

    def serial_text():
        return serial_log.read_text(errors="replace") if serial_log.exists() else ""

    def boot_count():
        return serial_text().count("ready: web GUI")

    def login():
        # Both versions use the injected test PIN (never logged).
        # PIN and must not log it. Accept either during transition.
        pins = re.findall(r"\[web\] PIN: (\d{6})", serial_text())
        for pin in [T.TEST_PIN] + pins[-1:]:
            status, _h, _b = client.post_form("/login", {"pin": pin})
            if status == 303 and client.cookie:
                return True
        return False

    def api():
        status, _h, data = client.request("GET", "/api/status")
        return json.loads(data.decode()) if status == 200 else None

    def wait_boot(prev):
        return bool(wait_for(lambda: boot_count() > prev, 300, "boot")) and bool(
            wait_for(login, 60, "login")
        )

    try:
        check("v0.12.0 boots", wait_boot(0))
        st = api()
        check("starting version 0.12.0 slot a",
              bool(st) and st["version"] == "0.12.0" and st["slot"] == "a",
              json.dumps(st)[:160] if st else "no api")
        csrf = csrf_of(client.get("/host")[2])
        status, headers, _ = client.post_multipart(
            "/update/upload", {"csrf": csrf}, update.name, update.read_bytes()
        )
        ok, msg = flash_of(headers)
        check("v0.13.0 update applied to inactive slot", ok, msg)
        # The update writer does not preserve yadoos.testpin
        # in all paths, so shut down, inject the test PIN
        # into the new slot-B entry, and boot again. This also
        # proves the pending slot survives a full power cycle.
        csrf = csrf_of(client.get("/host")[2])
        client.post_form("/host/power", {"csrf": csrf, "action": "shutdown", "confirm": "POWER"})
        try:
            qemu.wait(timeout=180)
        except subprocess.TimeoutExpired:
            qemu.kill(); qemu.wait()
        T.inject_test_pin(disk, "yadoos-b.conf")
        # QEMU -serial file: truncates on relaunch, so the boot
        # counter restarts from zero.
        prev = 0
        qemu = launch()
        check("reboot into slot B", wait_boot(prev))
        st = api()
        check("slot B is v0.13.0 with ops API fields",
              bool(st) and st["version"] == "0.13.0" and st["slot"] == "b"
              and "bridges" in st and "persistent" in st
              and "config_degraded" in st and "maintenance" in st,
              json.dumps(st)[:200] if st else "no api")
        status, _h, hist = client.request("GET", "/api/history?range=1h")
        host_html = client.get("/host")[2]
        pools_html = client.get("/pools")[2]
        peers_html = client.get("/peers")[2]
        check("v0.13.0 history API + setup progress + pools/peers pages",
              status == 200 and b'"samples"' in hist
              and "セットアップ進捗" in host_html
              and "ストレージプール" in pools_html
              and "ピア" in peers_html,
              f"history status={status} bytes={len(hist)}")
        csrf = csrf_of(host_html)
        client.post_form("/host/power", {"csrf": csrf, "action": "shutdown", "confirm": "POWER"})
        try:
            rc = qemu.wait(timeout=120)
            check("shutdown", True, f"rc={rc}")
        except subprocess.TimeoutExpired:
            check("shutdown", False, "timeout")
    finally:
        if qemu.poll() is None:
            qemu.kill()
            qemu.wait()
    print(f"\n{T.checks - len(T.failures)}/{T.checks} checks passed")
    if T.failures:
        print("FAILURES:", ", ".join(T.failures))
        sys.exit(1)


if __name__ == "__main__":
    main()
