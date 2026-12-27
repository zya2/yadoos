#!/usr/bin/env python3
"""GUI load bench: boot image at 1920x1080 (EDID), measure QEMU
host CPU% idle / cursor sweep / window drag, plus the guest's
own [gui] frame stats from the serial log.

Usage: bench-gui.py <image.img> [label]
TCG numbers are inflated vs real hardware; use for A/B only.
"""
import importlib.util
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
ROOT = Path(__file__).resolve().parent.parent
CLK = os.sysconf("SC_CLK_TCK")


def cpu_secs(pid):
    f = Path(f"/proc/{pid}/stat").read_text().split()
    return (int(f[13]) + int(f[14])) / CLK


def rss_mib(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) / 1024
    return 0


def measure(pid, secs, label, act=None):
    c0, t0 = cpu_secs(pid), time.time()
    if act:
        act(secs)
    else:
        time.sleep(secs)
    dt = time.time() - t0
    pct = (cpu_secs(pid) - c0) / dt * 100
    print(f"{label}: host CPU {pct:.1f}% of 1 core over {dt:.0f}s, "
          f"qemu RSS {rss_mib(pid):.0f} MiB", flush=True)
    return pct


def main():
    image = Path(sys.argv[1]).resolve()
    label = sys.argv[2] if len(sys.argv) > 2 else image.name
    print(f"== GUI bench {label} ({image.name}) ==", flush=True)
    ovmf_dirs = [Path("/usr/share/OVMF"),
                 Path.home() / "workspace/.tools-root/usr/share/OVMF"]
    ovmf_code = next(d / "OVMF_CODE_4M.fd" for d in ovmf_dirs
                     if (d / "OVMF_CODE_4M.fd").exists())
    work = Path(tempfile.mkdtemp(prefix="yado-bench-", dir=ROOT / "build"))
    disk = work / "disk.img"
    subprocess.run(["cp", "--sparse=always", str(image), str(disk)], check=True)
    T.inject_test_pin(disk)
    vars_file = work / "OVMF_VARS.fd"
    shutil.copy2(ovmf_code.parent / "OVMF_VARS_4M.fd", vars_file)
    serial_log = work / "serial.log"
    monitor = work / "monitor.sock"
    qemu = subprocess.Popen(
        [T.find_qemu(), "-machine", "pc", "-m", "2048", "-smp", "2",
         "-cpu", "qemu64,-svm",
         "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
         "-drive", f"if=pflash,format=raw,file={vars_file}",
         "-drive", f"file={disk},format=raw,if=virtio",
         "-netdev", "user,id=net0,hostfwd=tcp::18443-:8443",
         "-device", "virtio-net-pci,netdev=net0",
         "-device", "virtio-rng-pci",
         "-vga", "std",
         "-global", "VGA.xres=1920", "-global", "VGA.yres=1080",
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

    def mon(cmd):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect(str(monitor))
            s.recv(4096)
            s.sendall((cmd + "\n").encode())
            time.sleep(0.05)

    try:
        ok = T.wait_for(lambda: "ready: web GUI" in serial(), 300, "boot")
        print("boot ready:", bool(ok), flush=True)
        time.sleep(20)  # needle sweep + settle
        measure(qemu.pid, 20, "idle (meters on)")

        def sweep(secs):
            end = time.time() + secs
            x = 100
            while time.time() < end:
                x = 1800 if x == 100 else 100
                # usb-tablet absolute via monitor mouse_move (0..32767)
                mon(f"mouse_move {x * 32767 // 1920} {500 * 32767 // 1080}")
                time.sleep(0.05)
        measure(qemu.pid, 10, "cursor sweep", sweep)

        def drag(secs):
            # Press on host window title (~400,140), drag in circles.
            mon(f"mouse_move {400 * 32767 // 1920} {140 * 32767 // 1080}")
            time.sleep(0.3)
            mon("mouse_button 1")
            end = time.time() + secs
            i = 0
            while time.time() < end:
                i += 1
                x = 400 + (i % 20) * 30
                y = 140 + (i % 10) * 20
                mon(f"mouse_move {x * 32767 // 1920} {y * 32767 // 1080}")
                time.sleep(0.05)
            mon("mouse_button 0")
        measure(qemu.pid, 10, "window drag", drag)
        time.sleep(16)  # let a [gui] stats line land
        for line in serial().splitlines():
            if "[gui] frame" in line or "ui-scale" in line or "[gui] display" in line or "DRM" in line:
                print("serial:", line.strip(), flush=True)
    finally:
        qemu.kill()
        qemu.wait()


if __name__ == "__main__":
    main()
