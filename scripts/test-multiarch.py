#!/usr/bin/env python3
"""Multi-architecture guest boot verification (v0.13.0).

Boots every bundled qemu-system-* with the same machine/device
preset YadoOS generates (src/vm.rs ARCHES), checks firmware serial
output (or that the guest stays alive where firmware is silent),
captures QMP screendumps for sparc64/ppc/aarch64/riscv64, and
verifies qcow2 internal snapshots work on a non-x86 disk.

Uses the musl binaries from build/rootfs (run build.py first).
Screenshots land in docs/arch-<arch>.png.
"""
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROOTFS = ROOT / "build" / "rootfs"
DOCS = ROOT / "docs"
WORK = ROOT / "build" / "multiarch-test"
LOADER = ROOTFS / "lib" / "ld-musl-x86_64.so.1"

# arch -> (machine, cpu, ram, disk device, nic device, video args,
#          serial pattern or None, extra args)
ARCHES = {
    "aarch64": ("virt", "cortex-a72", 1024, "virtio-blk-pci", "virtio-net-pci",
                ["-device", "virtio-gpu-pci"], None, "uefi"),
    # arm: all virtio-mmio (Alpine armv7 has no PCI host).
    "arm": ("virt", "cortex-a15", 512, "virtio-blk-device", "virtio-net-device",
            ["-device", "virtio-gpu-device"], None, "uefi"),
    "ppc64": ("pseries", "POWER9", 1024, "scsi", "virtio-net-pci",
              ["-vga", "none", "-device", "VGA"], "SLOF", None),
    "ppc": ("mac99", "", 512, "ide", "sungem",
            ["-vga", "none", "-device", "VGA"], "OpenBIOS", None),
    "sparc64": ("sun4u", "", 512, "ide", "sunhme",
                [], "OpenBIOS for Sparc64", None),
    "sparc": ("SS-5", "", 256, "scsi-builtin", "lance",
              [], "CPUs:", None),
    # riscv64: edk2 UEFI (OpenSBI prints first), machine acpi=off,
    # CD stays on AHCI (verified with Alpine).
    "riscv64": ("virt,acpi=off", "", 1024, "virtio-blk-pci", "virtio-net-pci",
                ["-device", "virtio-gpu-pci"], "OpenSBI", "uefi"),
    "mips64": ("malta", "", 512, "ide", "pcnet",
               ["-vga", "none", "-device", "VGA"], None, None),
    "mips": ("malta", "", 256, "ide", "pcnet",
             ["-vga", "none", "-device", "VGA"], None, None),
    "s390x": ("s390-ccw-virtio", "", 1024, "virtio-blk-ccw", "virtio-net-ccw",
              [], "IPL", None),
    "alpha": ("clipper", "", 512, "ide", "e1000",
              ["-vga", "none", "-device", "VGA"], "PCI:", None),
    "m68k": ("virt", "m68040", 256, "virtio-blk-device", "virtio-net-device",
             [], None, None),
    "loongarch64": ("virt", "", 1024, "virtio-blk-pci", "virtio-net-pci",
                    ["-device", "virtio-gpu-pci"], None, "uefi"),
    # Guest-arch expansion (Alpine qemu-system-* remainder).
    # nios2/microblazeel have no Alpine package; ppc64 BE/LE
    # share qemu-system-ppc64 above.
    "i386": ("pc", "qemu32", 512, "virtio-blk-pci", "virtio-net-pci",
             ["-vga", "none", "-device", "VGA"], None, None),
    "riscv32": ("virt", "", 512, "virtio-blk-pci", "virtio-net-pci",
                ["-device", "virtio-gpu-pci"], "OpenSBI", None),
    "mips64el": ("malta", "MIPS64R2-generic", 512, "ide", "pcnet",
                 ["-vga", "none", "-device", "VGA"], None, None),
    "mipsel": ("malta", "", 256, "ide", "pcnet",
               ["-vga", "none", "-device", "VGA"], None, None),
    # hppa: disk/CD on the onboard LSI SCSI via legacy drives;
    # SeaBIOS PA-RISC prints on serial, then halts (no boot OS).
    "hppa": ("C3700", "", 512, "scsi-legacy", "rtl8139",
             [], "SeaBIOS PA-RISC", None),
    "sh4": ("r2d", "", 64, "ide", "rtl8139", [], None, None),
    "microblaze": ("petalogix-ml605", "", 256, "none", "onboard",
                   [], None, None),
    "xtensa": ("virt", "", 256, "virtio-blk-pci", "virtio-net-pci",
               ["-device", "virtio-gpu-pci"], None, None),
    "rx": ("gdbsim-r5f562n7", "", 16, "none", "none", [], None, None),
    "tricore": ("KIT_AURIX_TC277_TRB", "", 16, "none", "none",
                [], None, None),
    "avr": ("mega2560", "", 16, "none", "none", [], None, None),
    "hexagon": ("virt", "", 512, "none", "none", [], None, None),
    "or1k": ("virt", "", 512, "virtio-blk-pci", "virtio-net-pci",
             ["-device", "virtio-gpu-pci"], None, None),
}
SCREENSHOT = {"sparc64", "ppc", "aarch64", "riscv64"}
# CD attachment per arch: edk2 has no AHCI driver on
# aarch64/loongarch64 and the Alpine armv7 kernel has no PCI
# host, so those use virtio-scsi + scsi-cd (removable media,
# running swaps work; arm controller is mmio). riscv64 AHCI.
CD_DEV = {"aarch64": "scsi-cd-pci", "arm": "scsi-cd-mmio",
          "loongarch64": "scsi-cd-pci", "riscv64": "ahci",
          "i386": "ahci", "mipsel": "ide", "mips64el": "ide",
          "sh4": "ide", "hppa": "scsi-legacy"}


def qemu_cmd(arch):
    return [str(LOADER), "--library-path",
            f"{ROOTFS}/usr/lib:{ROOTFS}/lib",
            str(ROOTFS / "usr" / "bin" / f"qemu-system-{arch}")]


def run_arch(arch, spec):
    machine, cpu, ram, disk_dev, nic_dev, video, pattern, fw = spec
    disk = WORK / f"{arch}.qcow2"
    subprocess.run([str(LOADER), "--library-path",
                    f"{ROOTFS}/usr/lib:{ROOTFS}/lib",
                    str(ROOTFS / "usr" / "bin" / "qemu-img"),
                    "create", "-f", "qcow2", str(disk), "256M"],
                   check=True, capture_output=True)
    serial = WORK / f"{arch}.serial.log"
    qmp = WORK / f"{arch}.qmp"
    args = qemu_cmd(arch) + [
        "-L", str(ROOTFS / "usr" / "share" / "qemu"),
        "-machine", f"{machine},accel=tcg", "-m", str(ram),
        "-display", "none", "-vnc", "127.0.0.1:0,password=on",
        "-serial", f"file:{serial}", "-monitor", "none",
        "-qmp", f"unix:{qmp},server=on,wait=off",
    ]
    if disk_dev not in ("none", "scsi-legacy"):
        args += ["-blockdev", f"driver=file,node-name=hd0-file,filename={disk}",
                 "-blockdev", "driver=qcow2,node-name=hd0,file=hd0-file"]
    if nic_dev == "lance":
        args += ["-nic", "user,model=lance,mac=52:54:00:59:41:65"]
    elif nic_dev == "onboard":
        args += ["-nic", "user,mac=52:54:00:59:41:65"]
    elif nic_dev != "none":
        args += ["-netdev", "user,id=net0"]
    if cpu:
        args += ["-cpu", cpu]
    if disk_dev == "none":
        pass  # disk-less embedded board
    elif disk_dev == "scsi-legacy":
        args += ["-drive", f"file={disk},format=qcow2,if=scsi,index=0,id=hd0"]
    elif disk_dev == "ide":
        args += ["-device", "ide-hd,drive=hd0,bus=ide.0,unit=0"]
    elif disk_dev == "scsi":
        args += ["-device", "virtio-scsi-pci,id=scsi0",
                 "-device", "scsi-hd,drive=hd0,bus=scsi0.0,scsi-id=0,lun=0"]
    elif disk_dev == "scsi-builtin":
        args += ["-device", "scsi-hd,drive=hd0,scsi-id=0,lun=0"]
    else:
        args += ["-device", f"{disk_dev},drive=hd0"]
    if nic_dev not in ("lance", "onboard", "none"):
        args += ["-device", f"{nic_dev},netdev=net0,mac=52:54:00:59:41:65"]
    args += video
    if arch in CD_DEV:
        cd = WORK / f"{arch}-cd.raw"
        cd.write_bytes(b"\0" * 1048576)
        if CD_DEV[arch] == "scsi-legacy":
            # hppa onboard LSI SCSI: legacy drive, index 2.
            args += ["-drive",
                     f"file={cd},format=raw,if=scsi,index=2,id=cd0,media=cdrom,readonly=on"]
        else:
            args += ["-drive", f"file={cd},format=raw,if=none,id=cd0,media=cdrom"]
            if CD_DEV[arch] == "ahci":
                args += ["-device", "ahci,id=ahci0",
                         "-device", "ide-cd,drive=cd0,bus=ahci0.0"]
            elif CD_DEV[arch] == "ide":
                args += ["-device", "ide-cd,drive=cd0,bus=ide.0,unit=1"]
            elif CD_DEV[arch] in ("scsi-cd-pci", "scsi-cd-mmio"):
                ctl = ("virtio-scsi-device" if CD_DEV[arch] == "scsi-cd-mmio"
                       else "virtio-scsi-pci")
                args += ["-device", f"{ctl},id=scsi0",
                         "-device",
                         "scsi-cd,drive=cd0,bus=scsi0.0,channel=0,scsi-id=0,lun=0"]
            else:
                args += ["-device", f"{CD_DEV[arch]},drive=cd0"]
    if fw == "uefi":
        code_name = {"aarch64": "edk2-aarch64-code.fd",
                     "arm": "edk2-arm-code.fd",
                     "riscv64": "edk2-riscv-code.fd",
                     "loongarch64": "edk2-loongarch64-code.fd"}[arch]
        vars_name = {"riscv64": "edk2-riscv-vars.fd",
                     "loongarch64": "edk2-loongarch64-vars.fd"}.get(
                         arch, "edk2-arm-vars.fd")
        code = ROOTFS / "usr" / "share" / "qemu" / code_name
        vars_src = ROOTFS / "usr" / "share" / "qemu" / vars_name
        vars_dst = WORK / f"{arch}-vars.fd"
        data = vars_src.read_bytes()
        # pflash units must match the code size for virt machines.
        size = code.stat().st_size
        vars_dst.write_bytes(data[:size].ljust(size, b"\0"))
        args += ["-drive",
                 f"if=pflash,unit=0,format=raw,readonly=on,file={code}",
                 "-drive", f"if=pflash,unit=1,format=raw,file={vars_dst}"]
    env = dict(os.environ, QEMU_MODULE_DIR=str(ROOTFS / "usr" / "lib" / "qemu"))
    proc = subprocess.Popen(args, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, env=env)
    deadline = time.time() + 25
    ok = False
    shot = ""
    try:
        while time.time() < deadline:
            text = serial.read_text(errors="replace") if serial.exists() else ""
            if pattern and pattern in text:
                ok = True
                break
            if proc.poll() is not None:
                break
            if not pattern and time.time() > deadline - 18:
                ok = True  # silent firmware: alive after 7s = booted
                break
            time.sleep(0.5)
        if ok and arch in SCREENSHOT:
            time.sleep(4)  # let firmware paint
            shot = screendump(qmp, arch)
    finally:
        proc.terminate()
        try:
            out = proc.communicate(timeout=5)[0].decode(errors="replace")
        except subprocess.TimeoutExpired:
            proc.kill()
            out = proc.communicate()[0].decode(errors="replace")
    text = serial.read_text(errors="replace") if serial.exists() else ""
    first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    status = "OK " if ok else "FAIL"
    print(f"[{status}] {arch:12s} serial: {first[:70]!r} {shot}")
    if not ok:
        print("  qemu out:", out[:400])
        print("  serial:", text[:400])
    return ok


def screendump(qmp_path, arch):
    ppm = WORK / f"{arch}.ppm"
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(10)
            s.connect(str(qmp_path))
            f = s.makefile("rw")
            f.readline()
            f.write('{"execute":"qmp_capabilities"}\n'); f.flush(); f.readline()
            f.write(json.dumps({"execute": "screendump",
                                "arguments": {"filename": str(ppm)}}) + "\n")
            f.flush(); f.readline()
        from PIL import Image
        png = DOCS / f"arch-{arch}.png"
        Image.open(ppm).save(png)
        return f"screenshot {png.name}"
    except Exception as e:
        return f"screenshot failed: {e}"


def snapshot_check():
    """qcow2 internal snapshot on a non-x86 (sparc64) disk."""
    disk = WORK / "sparc64.qcow2"
    img = [str(LOADER), "--library-path", f"{ROOTFS}/usr/lib:{ROOTFS}/lib",
           str(ROOTFS / "usr" / "bin" / "qemu-img")]
    subprocess.run(img + ["snapshot", "-c", "archtest", str(disk)],
                   check=True, capture_output=True)
    out = subprocess.run(img + ["snapshot", "-l", str(disk)],
                         check=True, capture_output=True, text=True).stdout
    ok = "archtest" in out
    print(f"[{'OK ' if ok else 'FAIL'}] qcow2 internal snapshot (sparc64 disk)")
    return ok


def run_fmtowns():
    """FM TOWNS is MAME, not QEMU: no-ROM must error clearly;
    with a ROM dir (YADOOS_TOWNS_ROMPATH) a frame must appear."""
    mame = ROOTFS / "usr" / "bin" / "mame"
    if not mame.exists():
        print("[FAIL] fmtowns      mame binary missing in rootfs")
        return False
    base = [str(LOADER), "--library-path", f"{ROOTFS}/usr/lib:{ROOTFS}/lib",
            str(mame), "fmtowns", "-cfg_directory", str(WORK / "towns-cfg"),
            "-skip_gameinfo", "-video", "none", "-noswitchres",
            "-sound", "none", "-ramsize", "4M"]
    env = dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy")
    empty = WORK / "towns-empty-roms"; empty.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(base + ["-rompath", str(empty)], capture_output=True,
                       text=True, timeout=60, env=env)
    ok = r.returncode != 0 and "fmt_sys.rom NOT FOUND" in (r.stdout + r.stderr)
    print(f"[{'OK ' if ok else 'FAIL'}] fmtowns      no-ROM error (exit {r.returncode})")
    rompath = os.environ.get("YADOOS_TOWNS_ROMPATH", "")
    if ok and rompath:
        lua = WORK / "towns-frame.lua"
        frame = WORK / "towns-frame.raw"
        lua.write_text(
            'local n=0 emu.register_frame_done(function() n=n+1 '
            'if n>=120 then for _,s in pairs(manager.machine.screens) do '
            'local px,w,h=s:pixels() local f=io.open("' + str(frame) + '","wb") '
            'f:write(w.."x"..h.." ") f:write(px) f:close() break end '
            'manager.machine:exit() end end, "t")\n')
        r = subprocess.run(base + ["-rompath", rompath,
                                   "-autoboot_script", str(lua)],
                           capture_output=True, text=True, timeout=120, env=env)
        ok = r.returncode == 0 and frame.exists() and frame.stat().st_size > 100000
        head = frame.read_bytes()[:16] if frame.exists() else b""
        print(f"[{'OK ' if ok else 'FAIL'}] fmtowns      ROM frame {head!r}")
    return ok


def _mame_base(driver):
    mame = ROOTFS / "usr" / "bin" / "mame"
    return [str(LOADER), "--library-path", f"{ROOTFS}/usr/lib:{ROOTFS}/lib",
            str(mame), driver, "-cfg_directory", str(WORK / f"{driver}-cfg"),
            "-skip_gameinfo", "-video", "none", "-noswitchres",
            "-sound", "none"]


def run_x68000():
    """X68000 ROM is bring-your-own: empty rompath must error."""
    if not (ROOTFS / "usr" / "bin" / "mame").exists():
        print("[FAIL] x68000       mame binary missing in rootfs")
        return False
    env = dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy")
    empty = WORK / "x68-empty-roms"; empty.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(_mame_base("x68kxvi") + ["-rompath", str(empty)],
                       capture_output=True, text=True, timeout=60, env=env)
    out = r.stdout + r.stderr
    ok = r.returncode != 0 and "NOT FOUND" in out
    print(f"[{'OK ' if ok else 'FAIL'}] x68000       no-ROM error (exit {r.returncode})")
    if not ok:
        print("  mame out:", out[:400])
    return ok


def run_msx():
    """MSX boots from bundled C-BIOS: frame must appear."""
    import shutil as _sh
    romdir = WORK / "msx-roms" / "nms8250"
    romdir.mkdir(parents=True, exist_ok=True)
    cbios = ROOTFS / "usr" / "share" / "yadoos" / "cbios"
    for src, dst in [("cbios_main_msx2_jp.rom", "d23c256eac.ic119"),
                     ("cbios_sub.rom", "d23128ec.ic118"),
                     ("cbios_disk.rom", "v1.08.ic117")]:
        if not (cbios / src).exists():
            print(f"[FAIL] msx          C-BIOS {src} missing in rootfs")
            return False
        _sh.copy2(cbios / src, romdir / dst)
    lua = WORK / "msx-frame.lua"; frame = WORK / "msx-frame.raw"
    if frame.exists():
        frame.unlink()
    lua.write_text(
        'local n=0 emu.register_frame_done(function() n=n+1 '
        'if n>=300 then for _,s in pairs(manager.machine.screens) do '
        'local px,w,h=s:pixels() local f=io.open("' + str(frame) + '","wb") '
        'f:write(w.."x"..h.." ") f:write(px) f:close() break end '
        'manager.machine:exit() end end, "t")\n')
    env = dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy")
    r = subprocess.run(_mame_base("nms8250") + [
        "-bios", "v1.08", "-rompath", str(WORK / "msx-roms"),
        "-autoboot_script", str(lua)],
        capture_output=True, text=True, timeout=120, env=env)
    ok = r.returncode == 0 and frame.exists() and frame.stat().st_size > 100000
    head = frame.read_bytes()[:16] if frame.exists() else b""
    print(f"[{'OK ' if ok else 'FAIL'}] msx          C-BIOS frame {head!r}")
    if not ok:
        print("  mame out:", (r.stdout + r.stderr)[:400])
    return ok


def run_pc98():
    """PC-98 DOSBox-X: binary present and reports its version;
    the nested-YadoOS evidence test proves the boot screen."""
    exe = ROOTFS / "usr" / "bin" / "dosbox-x"
    if not exe.exists():
        print("[FAIL] pc98         dosbox-x missing in rootfs")
        return False
    env = dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy",
               HOME=str(WORK))
    try:
        r = subprocess.run([str(LOADER), "--library-path",
                            f"{ROOTFS}/usr/lib:{ROOTFS}/lib", str(exe),
                            "-version"],
                           capture_output=True, text=True, timeout=30, env=env)
        out = r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        out = ""
    ok = "DOSBox" in out
    print(f"[{'OK ' if ok else 'FAIL'}] pc98         dosbox-x {out.strip().splitlines()[0][:60] if out.strip() else 'no version output'}")
    return ok


def main():
    if not (ROOTFS / "usr" / "bin" / "qemu-system-sparc64").exists():
        sys.exit("build/rootfs missing qemu-system-*; run build.py first")
    WORK.mkdir(parents=True, exist_ok=True)
    only = sys.argv[1:] or list(ARCHES) + ["fmtowns", "pc98", "x68000", "msx"]
    results = {a: run_arch(a, ARCHES[a]) for a in only if a in ARCHES}
    if "fmtowns" in only:
        results["fmtowns"] = run_fmtowns()
    for name, fn in [("pc98", run_pc98), ("x68000", run_x68000),
                     ("msx", run_msx)]:
        if name in only:
            results[name] = fn()
    if not sys.argv[1:]:
        results["snapshot"] = snapshot_check()
    passed = sum(results.values())
    print(f"multiarch: {passed}/{len(results)} passed")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
