#!/usr/bin/env python3
"""YadoOS ISO test.

Boots the hybrid ISO as CD-ROM under UEFI (installs to a blank
target, boot medium excluded), as CD-ROM under legacy BIOS, and
as a USB storage disk (hybrid), then boots the installed disk
alone. The shipped ISO never carries a test PIN; this script
rewrites boot/grub/grub.cfg in a *copy* via xorriso replay.

Usage: python3 scripts/test-iso.py [iso]
"""

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import importlib.util

_spec = importlib.util.spec_from_file_location(
    "test_yadoos", Path(__file__).resolve().parent / "test-yadoos.py"
)
T = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(T)
Client, check, csrf_of, find_qemu, flash_of, wait_for = (
    T.Client, T.check, T.csrf_of, T.find_qemu, T.flash_of, T.wait_for,
)

ROOT = Path(__file__).resolve().parent.parent
VERSION = "0.13.0"


def xorriso_cmd():
    host = shutil.which("xorriso")
    if host:
        return [host]
    tools = ROOT / "build/iso-hosttools"
    loader = tools / "lib/ld-musl-x86_64.so.1"
    if loader.exists():
        return [str(loader), "--library-path",
                f"{tools}/usr/lib:{tools}/lib", str(tools / "usr/bin/xorriso")]
    raise SystemExit("xorriso not found (run build.py first)")


def make_test_iso(iso, work):
    data = iso.read_bytes()
    check("shipped ISO has no testpin", b"yadoos.testpin=" not in data)
    check("shipped ISO has live token", b"yadoos.live=1" in data)
    cfg = work / "grub.cfg"
    subprocess.run(
        xorriso_cmd() + ["-osirrox", "on", "-indev", str(iso),
                         "-extract", "/boot/grub/grub.cfg", str(cfg)],
        check=True, capture_output=True)
    text = cfg.read_text()
    text = text.replace("yadoos.live=1",
                        f"yadoos.live=1 yadoos.testpin={T.TEST_PIN}")
    cfg.write_text(text)
    test_iso = work / "yadoos-test.iso"
    subprocess.run(
        xorriso_cmd() + ["-indev", str(iso), "-outdev", str(test_iso),
                         "-boot_image", "any", "replay",
                         "-map", str(cfg), "/boot/grub/grub.cfg",
                         "-commit"],
        check=True, capture_output=True)
    return test_iso


def boot(work, tag, firmware, cd=None, usb=None, disks=()):
    serial_log = work / f"serial-{tag}.log"
    monitor = work / f"monitor-{tag}.sock"
    args = [find_qemu(), "-machine", "pc", "-m", "4096", "-smp", "2"]
    if firmware == "uefi":
        ovmf_dirs = [Path("/usr/share/OVMF"),
                     Path.home() / "workspace/.tools-root/usr/share/OVMF"]
        ovmf_code = next(
            (d / "OVMF_CODE_4M.fd" for d in ovmf_dirs
             if (d / "OVMF_CODE_4M.fd").exists()),
            ovmf_dirs[0] / "OVMF_CODE_4M.fd")
        vars_file = work / f"OVMF_VARS-{tag}.fd"
        shutil.copy2(ovmf_code.parent / "OVMF_VARS_4M.fd", vars_file)
        args += ["-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
                 "-drive", f"if=pflash,format=raw,file={vars_file}"]
    if cd is not None:
        args += ["-drive", f"file={cd},format=raw,if=ide,index=2,media=cdrom,readonly=on",
                 "-boot", "d"]
    for disk in disks:
        args += ["-drive", f"file={disk},format=raw,if=virtio"]
    args += ["-device", "qemu-xhci,id=xhci",
             "-device", "usb-tablet,bus=xhci.0",
             "-device", "usb-kbd,bus=xhci.0"]
    if usb is not None:
        args += ["-drive", f"file={usb},format=raw,if=none,id=usbdisk,readonly=on",
                 "-device", "usb-storage,bus=xhci.0,drive=usbdisk,bootindex=1"]
    args += [
        "-netdev",
        f"user,id=net0,hostfwd=tcp::{T.HTTPS_PORT}-:8443,hostfwd=tcp::{T.WEB_PORT}-:8080",
        "-device", "virtio-net-pci,netdev=net0",
        "-device", "virtio-rng-pci",
        "-vga", "std",
        "-serial", f"file:{serial_log}",
        "-monitor", f"unix:{monitor},server,nowait",
        "-display", "none",
    ]
    env = {**os.environ,
           "QEMU_MODULE_DIR": str(Path.home() / "workspace/.tools-root/usr/lib/x86_64-linux-gnu/qemu")}
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                            stderr=open(work / f"qemu-stderr-{tag}.log", "wb"),
                            env=env)
    return proc, serial_log, monitor


def screenshot(monitor, png_path):
    # Retry: the scaled GUI blit may still be painting when the
    # Web login first answers (v0.5.6 logical-canvas scaling).
    ppm = Path(str(png_path) + ".ppm")
    for _ in range(15):
        try:
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(10)
                sock.connect(str(monitor))
                sock.recv(4096)
                sock.sendall(f"screendump {ppm}\n".encode())
                time.sleep(1)
            T.ppm_to_png(ppm, png_path)
            ppm.unlink(missing_ok=True)
            if png_path.exists() and png_path.stat().st_size > 10000:
                return True
        except Exception as exc:
            print(f"  screenshot retry: {exc}", flush=True)
        time.sleep(3)
    return False


def wait_login(client, timeout=300):
    def try_login():
        status, _h, _b = client.post_form("/login", {"pin": T.TEST_PIN})
        return status == 303 and bool(client.cookie)
    return bool(wait_for(try_login, timeout, "login"))


def shutdown(proc, client, name):
    try:
        csrf = csrf_of(client.get("/host")[2])
        client.post_form("/host/power", {"csrf": csrf, "action": "shutdown",
                                         "confirm": "POWER"})
        proc.wait(timeout=120)
        check(name, True)
    except Exception as exc:
        check(name, False, str(exc))
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def main():
    iso = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / f"build/yadoos-v{VERSION}.iso"
    if not iso.exists():
        raise SystemExit(f"ISO not found: {iso}")
    work = Path(tempfile.mkdtemp(prefix="yadoos-iso-", dir=ROOT / "build"))
    print(f"iso test: {iso} work={work}", flush=True)
    test_iso = make_test_iso(iso, work)
    target = work / "target.img"
    with open(target, "wb") as f:
        f.truncate(8 * 1024 * 1024 * 1024)

    # 1. UEFI CD-ROM boot + install to blank target.
    client = Client()
    proc, _serial, monitor = boot(work, "uefi-cd", "uefi", cd=test_iso, disks=[target])
    try:
        check("UEFI CD boot + login", wait_login(client))
        status, _h, data = client.request("GET", "/api/status")
        check("UEFI CD live mode API",
              status == 200 and b'"live":true' in data
              and b'"persistent":false' in data
              and f'"version":"{VERSION}"'.encode() in data,
              data[:160].decode(errors="replace"))
        _s, _h, html = client.get("/host")
        check("live banner shown",
              "ライブモード：再起動で消えます、インストールしてください" in html)
        check("CD boot medium excluded",
              "/dev/sr0" in html and "起動メディアのため選択できません" in html)
        check("target disk listed", "/dev/vda" in html)
        check("UEFI GUI screenshot",
              screenshot(monitor, ROOT / "docs/gui-iso-uefi.png"))
        csrf = csrf_of(html)
        _s, headers, _b = client.post_form("/installer/start", {
            "csrf": csrf, "disk": "vda", "migrate": "on"})
        ok, msg = flash_of(headers)
        check("installer refuses without double confirmation", not ok, msg)
        _s, headers, _b = client.post_form("/installer/start", {
            "csrf": csrf, "disk": "vda", "migrate": "on", "ack": "on",
            "confirm": "INSTALL"})
        ok, msg = flash_of(headers)
        check("installer starts with confirmation", ok, msg)

        def done():
            # NB: the v0.13.0 setup card contains the static text
            # "インストール完了後、..." -- match the installer
            # stage/message, not that substring.
            _s, _h, page = client.get("/host")
            return page if ("インストールが完了しました" in page
                            or "インストール失敗" in page) else None

        page = wait_for(done, 600, "install completion")
        check("install from ISO completes",
              bool(page) and "インストールが完了しました" in page)
        shutdown(proc, client, "shutdown after ISO install")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    # Installed entry must not retain live/testpin tokens.
    tools = Path.home() / "workspace/.tools-root/usr/bin"
    mtype = shutil.which("mtype") or str(tools / "mtype")
    entry = subprocess.run(
        [mtype, "-i", f"{target}@@1048576", "::/loader/entries/yadoos-a.conf"],
        check=True, capture_output=True, text=True,
        env={**os.environ, "MTOOLS_SKIP_CHECK": "1"}).stdout
    check("installed entry has no live/testpin",
          "yadoos.live=" not in entry and "yadoos.testpin=" not in entry
          and "yadoos.disk=" in entry, entry.strip().splitlines()[-1])
    T.inject_test_pin(target)

    # 2. Installed disk boots alone (not live, persistent).
    client = Client()
    proc, _serial, _monitor = boot(work, "installed", "uefi", disks=[target])
    try:
        check("installed disk boots alone", wait_login(client))
        status, _h, data = client.request("GET", "/api/status")
        check("installed system persistent, not live",
              status == 200 and b'"live":false' in data
              and b'"persistent":true' in data
              and b'"slot":"a"' in data,
              data[:160].decode(errors="replace"))
        shutdown(proc, client, "installed system shutdown")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    # 3. Legacy BIOS CD-ROM boot.
    client = Client()
    proc, _serial, monitor = boot(work, "bios-cd", "bios", cd=test_iso)
    try:
        check("BIOS CD boot + login", wait_login(client))
        status, _h, data = client.request("GET", "/api/status")
        check("BIOS CD live mode API",
              status == 200 and b'"live":true' in data,
              data[:160].decode(errors="replace"))
        check("BIOS GUI screenshot",
              screenshot(monitor, ROOT / "docs/gui-iso-bios.png"))
        shutdown(proc, client, "BIOS live shutdown")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    # 4. USB hybrid boot (ISO attached as USB storage disk).
    client = Client()
    proc, _serial, _monitor = boot(work, "uefi-usb", "uefi", usb=test_iso)
    try:
        check("USB hybrid boot + login", wait_login(client))
        status, _h, data = client.request("GET", "/api/status")
        check("USB hybrid live mode API",
              status == 200 and b'"live":true' in data,
              data[:160].decode(errors="replace"))
        _s, _h, html = client.get("/host")
        check("USB boot medium excluded",
              "起動メディアのため選択できません" in html
              and ("/dev/sda" in html or "/dev/sdb" in html))
        shutdown(proc, client, "USB live shutdown")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    print(f"\n{T.checks - len(T.failures)}/{T.checks} checks passed")
    if T.failures:
        print("FAILURES:", ", ".join(T.failures))
        sys.exit(1)


if __name__ == "__main__":
    main()
