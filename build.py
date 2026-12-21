#!/usr/bin/env python3
"""Build YadoOS (宿OS): kernel + initramfs + bootable disk image (+ zip).

Borrowed from Alpine Linux: linux-lts kernel + curated driver modules
(storage / wired NICs / KVM / TUN-TAP), systemd-boot EFI binary, and
QEMU (qemu-system-x86_64 + qemu-img + OVMF/SeaBIOS firmware).
Everything else is ours: the Rust /init binary (PID 1 + DHCP + module
autoloading + VM manager over QMP + DCUI-style console GUI + web GUI).
No systemd userland, no libvirt, no shell.

Disk image layout (GPT, UEFI boot):
  p1 ESP   1 GiB   FAT32  label YADOESP   bootloader + A/B slots
                                          (slots/a, slots/b)
  p2 data  4 GiB   ext4   label YADODATA  /data: yadoos.conf, VM
                                          disks, templates, ISO, TLS
                                          (installer: rest of disk)

Usage:
  python3 build.py            # kernel + initramfs + build/yadoos-*.img
  python3 build.py --zip      # also copy .img + .iso next to the project
                              # and build the Windows QEMU starter zip there
  python3 build.py --no-iso   # skip the hybrid ISO (UEFI+BIOS live/
                              # installer; built by default)
  python3 build.py --no-image # kernel + initramfs only
  python3 build.py --no-cargo # reuse the already-built Rust binary

Requires: python3, cargo with x86_64-unknown-linux-musl target,
mkfs.vfat + mtools, mkfs.ext4, network to dl-cdn.alpinelinux.org.
Downloads are cached in build/cache/.
"""

import binascii
import datetime
import gzip
import hashlib
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import time
import urllib.request
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / "build"
CACHE = BUILD / "cache"
ROOTFS = BUILD / "rootfs"
VERSION = "0.11.0"

# build.py VERSION and Cargo.toml must agree (the binary reports
# CARGO_PKG_VERSION; the ISO marker / starter names come from here).
_cargo = (Path(__file__).parent / "Cargo.toml").read_text()
_m = re.search(r'^version = "([^"]+)"', _cargo, re.M)
assert _m and _m.group(1) == VERSION, (
    f"build.py VERSION={VERSION} != Cargo.toml {_m.group(1) if _m else '?'}"
)

ALPINE_BRANCH = "v3.25"
ALPINE_BASE = f"https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}"
ARCH = "x86_64"

# QEMU is the borrowed hypervisor core. Dependencies are resolved
# from the Alpine package index.
PACKAGES = [
    "qemu-system-x86_64",
    # v0.8.0 multi-architecture guests (TCG): one qemu-system-*
    # per guest arch + its firmware (OpenBIOS/SLOF/edk2-arm/
    # PALcode/OpenSBI are in the qemu share dir / firmware pkgs).
    "qemu-system-aarch64", "qemu-system-arm",
    "qemu-system-ppc64", "qemu-system-ppc",
    "qemu-system-sparc64", "qemu-system-sparc",
    "qemu-system-riscv64",
    "qemu-system-mips64", "qemu-system-mips",
    "qemu-system-s390x", "qemu-system-alpha",
    "qemu-system-m68k", "qemu-system-loongarch64",
    # Guest-arch expansion: every remaining qemu-system-* Alpine
    # packages (i386/riscv32/mipsel/mips64el/hppa/sh4/microblaze/
    # xtensa/rx/tricore/avr/hexagon/or1k). Alpine has no
    # qemu-system-nios2 or qemu-system-microblazeel, so those two
    # upstream targets are not bundled. ppc64 BE/LE share the
    # existing qemu-system-ppc64 (BE target, pseries guest).
    "qemu-system-i386", "qemu-system-riscv32",
    "qemu-system-mipsel", "qemu-system-mips64el",
    "qemu-system-hppa", "qemu-system-sh4",
    "qemu-system-microblaze", "qemu-system-xtensa",
    "qemu-system-rx", "qemu-system-tricore",
    "qemu-system-avr", "qemu-system-hexagon",
    "qemu-system-or1k",
    "qemu-hw-display-virtio-gpu-pci",
    "qemu-img",
    # Alpine splits virtio-vga into a subpackage; the detailed VM
    # settings expose it as a video adapter choice. (QXL is not
    # offered: its module needs the SPICE/EGL/Mesa stack.)
    "qemu-hw-display-virtio-vga",
    # USB host passthrough (usb-host device; pulls libusb) so an
    # FTDI serial adapter can be handed to a TokiOS guest with its
    # DCD/PPS path intact, and ALSA audio output (pulls alsa-lib)
    # so VM sound can reach the onboard codec / USB audio.
    "qemu-hw-usb-host",
    "qemu-audio-alsa",
    # NOTE: Alpine's "ovmf" package is deliberately NOT included:
    # its 0.0.202611 build never initializes the guest display
    # under TCG. UEFI guests use QEMU's bundled edk2 instead
    # (/usr/share/qemu/edk2-x86_64-code.fd + edk2-i386-vars.fd).
    "seabios",
    "tzdata",
    # Installer formats the target ESP/data partitions with these.
    "dosfstools",
    # SMART disk health for host alerts (v0.5.0).
    "smartmontools",
    "e2fsprogs",
    # Management-plane firewall (v0.6.0 NIC roles): nftables
    # drops Web/VNC/API ports on VM-network NICs and guest taps.
    "nftables",
    # v0.11.0 FM TOWNS guest: MAME (fmtowns driver) runtime libs.
    # The mame binary itself comes from Alpine edge/testing (see
    # MAME_APK below; v3.25 has no mame package). Its DT_NEEDED
    # libs all exist in v3.25 except libGL/libpulse, which are
    # stubbed (see extract_mame): real Mesa drags in gallium +
    # LLVM (~230MB) and PulseAudio drags in GStreamer, while
    # headless MAME (SDL dummy video, software renderer, SDL
    # ALSA audio) never calls either.
    "sdl2", "sdl2_ttf", "libx11", "libxi", "libdrm",
    "fontconfig", "libjpeg-turbo", "libflac", "sqlite-libs",
    "portaudio", "portmidi", "alsa-lib",
]

# MAME for the FM TOWNS guest (v0.11.0). Alpine v3.25 main/
# community have no mame package; edge/testing has 0.285-r2
# (apk 120MB, usr/bin/mame alone 408MB stripped, gzip ~120MB).
# Only the binary is taken (no mame-data/lang/hash: YadoOS
# drives it headless via Lua). Pinned by URL + SHA-256; edge
# is rolling, so a future rebuild must bump both together.
MAME_APK_URL = ("https://dl-cdn.alpinelinux.org/alpine/edge/testing/"
                "x86_64/mame-0.285-r2.apk")
MAME_APK_SHA256 = ("edbea7d13460a95c50248319a3792f0ffd356f29b3742ada20ac19512f5c4e36")
MAME_VERSION = "0.285"

# Kernel: generic real-hardware build (not linux-virt). Modules are
# shipped decompressed; build.py resolves the dependency closure of the
# seed drivers below from modules.dep, and our init autoloads by modalias
# (modules.alias) at boot, so the same image works on arbitrary PCs.
KERNEL_PACKAGE = "linux-lts"
BOOTLOADER_PACKAGE = "systemd-boot"  # EFI binary only, no systemd userland

FIRMWARE_PACKAGES = [
    "linux-firmware-rtl_nic",  # Realtek r8169/r8125/r8152 etc.
    "linux-firmware-tigon",    # Broadcom tg3
    "linux-firmware-bnx2",     # Broadcom NetXtreme II
    "linux-firmware-bnx2x",    # Broadcom NetXtreme II 10GbE
    "linux-firmware-cxgb4",    # Chelsio T4/T5/T6
    "linux-firmware-qed",      # Marvell/QLogic FastLinQ (qede)
    "linux-firmware-qlogic",   # QLogic qlcnic
    "linux-firmware-tehuti",   # Tehuti 10GbE
    "linux-firmware-e100",     # Intel PRO/100
    "linux-firmware-kaweth",   # USB Kawasaki LSI
    # bnxt_en uses on-card NVRAM firmware on most adapters and
    # Alpine has no bnxt firmware package; linux-firmware-mellanox
    # is 106MB (mlxsw switch firmware) and mlx4/mlx5 NICs do not
    # need a firmware file, so both are omitted.
]

MODULE_SEEDS = [
    # core / misc
    "af_packet",        # raw packet socket for the DHCP client
    "virtio_pci", "virtio_rng", "rng_core",
    "usbhid", "hid_generic", "evdev",  # USB keyboard on real hardware
    # GUI console input: PS/2 mouse (USB HID + evdev already above).
    # Display deliberately uses the firmware framebuffer (efifb/
    # simpledrm, built into the kernel): loading a DRM driver such as
    # bochs takes over the aperture without a modeset and leaves a
    # black screen, while the firmware GOP scanout is already live.
    "psmouse", "mousedev",
    # KVM hardware virtualization, bridge networking (tap/vhost),
    # VLAN tags and VFIO PCI passthrough (GPU).
    "kvm", "kvm_intel", "kvm_amd", "tun", "bridge", "vhost_net", "vhost",
    "8021q", "vfio", "vfio_pci", "vfio_iommu_type1",
    "nf_tables", "nf_conntrack", "nft_ct",
    # USB serial (guest passthrough candidates)
    "usbserial", "ftdi_sio", "cp210x", "ch341", "pl2303", "cdc_acm",
    # filesystems for the persistent partitions, plus ISO live
    # media: CD-ROM (isofs/udf), Ventoy .iso file (loop), and
    # Ventoy/Rufus USB partitions (exfat/ntfs3).
    "vfat", "ext4", "nls_cp437", "nls_iso8859_1", "nls_utf8", "crc32c_cryptoapi",
    "isofs", "udf", "loop", "exfat", "ntfs3",
    # storage: SATA/AHCI, IDE, NVMe, USB, MMC/SD, virtio
    "ahci", "ata_piix", "ata_generic", "sata_nv", "sata_sil", "sata_sil24",
    "sata_via", "sata_uli", "pata_amd", "pata_via", "pata_sis", "pata_atiixp",
    "nvme", "virtio_blk", "virtio_scsi", "sd_mod", "sr_mod",
    "xhci_pci", "ehci_pci", "uhci_hcd", "ohci_pci", "usb_storage", "uas",
    "mmc_block", "sdhci_pci",
    # wired NICs: Intel, Realtek, Broadcom, Qualcomm/Atheros, Marvell,
    # NVIDIA, VIA, SiS, virtio, USB Ethernet dongles. (Wi-Fi is not
    # supported; see README.)
    "virtio_net", "e1000", "e1000e", "igb", "igc", "ixgbe", "i40e",
    "ice", "iavf", "igbvf", "ixgbevf",  # Intel E800 + SR-IOV VFs
    "r8169", "realtek", "tg3", "bnx2", "bnx2x", "bnxt_en",
    "mlx4_en", "mlx5_core",  # Mellanox/NVIDIA ConnectX
    "cxgb4", "qlcnic", "qede",  # Chelsio / QLogic / Marvell FastLinQ
    "ena", "gve", "mana", "enic",  # Amazon/Google/Azure/Cisco virtual NICs
    "sfc", "be2net", "amd_xgbe", "ngbe", "txgbe", "tehuti",
    "atlantic", "atl1", "atl1c", "atl1e", "atl2", "alx", "sky2",
    "forcedeth", "8139cp", "8139too", "pcnet32", "e100", "via_rhine",
    "via_velocity", "sis900", "sis190", "b44", "jme",
    "cdc_ether", "cdc_ncm", "cdc_eem", "rndis_host", "asix",
    "ax88179_178a", "r8152", "r8153_ecm", "smsc95xx", "smsc75xx",
    "lan78xx", "lan743x", "rtl8150", "dm9601", "sr9700", "mcs7830",
    "pegasus", "catc", "kaweth", "plusb", "zaurus",
    # host audio output: onboard HDA (Intel/AMD/NVIDIA controllers
    # via snd_hda_intel + codec drivers), USB audio, AC97-era
    # onboard (intel8x0 / via82xx). Dependency closure pulls the
    # ALSA core (snd, snd_pcm, snd_hda_core, ...).
    "snd_hda_intel", "snd_hda_codec_generic", "snd_hda_codec_hdmi",
    "snd_hda_codec_realtek_lib", "snd_hda_codec_alc882",
    "snd_hda_codec_alc269", "snd_hda_codec_alc662",
    "snd_hda_codec_conexant", "snd_hda_codec_via",
    "snd_hda_codec_idt", "snd_hda_codec_analog",
    "snd_hda_codec_cmedia", "snd_hda_codec_ca0132",
    "snd_usb_audio", "snd_intel8x0", "snd_via82xx",
]

# Disk image layout (MiB). scripts/test-qemu.py mirrors these numbers.
ESP_MIB, DATA_MIB = 1024, 4096
ESP_LABEL, DATA_LABEL = "YADOESP", "YADODATA"


def fetch(url: str, dest: Path, max_age_days: float | None = None,
          expected_size: int | None = None) -> Path:
    """Download to the cache. A cached file is reused only when it
    is non-empty, younger than max_age_days (when given) and, when
    the index advertises a size, exactly that size; a fresh
    download is size-checked too, so a truncated/poisoned cache
    entry is re-fetched instead of silently trusted (audit
    v0.5.3 B-M11)."""
    if dest.exists() and dest.stat().st_size > 0:
        fresh = max_age_days is None or \
            (time.time() - dest.stat().st_mtime) < max_age_days * 86400
        size_ok = expected_size is None or dest.stat().st_size == expected_size
        if fresh and size_ok:
            return dest
        print(f"  cache stale/size mismatch, re-fetching {dest.name}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    print(f"  download {url}")
    tmp = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(url) as resp, open(tmp, "wb") as out:
        shutil.copyfileobj(resp, out)
    if expected_size is not None and tmp.stat().st_size != expected_size:
        got = tmp.stat().st_size
        tmp.unlink(missing_ok=True)
        raise SystemExit(
            f"download size mismatch for {url}: got {got}, index says {expected_size}"
        )
    tmp.rename(dest)
    return dest


def parse_index(data: bytes, repo: str, packages: dict, provides: dict) -> None:
    text = data.decode("utf-8", "replace")
    for block in text.strip().split("\n\n"):
        fields = {}
        for line in block.splitlines():
            if len(line) > 2 and line[1] == ":":
                fields[line[0]] = line[2:]
        name = fields.get("P")
        if not name:
            continue
        fields["repo"] = repo
        # First index wins for a given name (main before community).
        packages.setdefault(name, fields)
        for prov in fields.get("p", "").split():
            provides.setdefault(prov.split("=")[0], fields)


def load_indexes() -> tuple[dict, dict]:
    packages: dict = {}
    provides: dict = {}
    for repo in ("main", "community"):
        url = f"{ALPINE_BASE}/{repo}/{ARCH}/APKINDEX.tar.gz"
        path = fetch(url, CACHE / f"APKINDEX-{ALPINE_BRANCH}-{repo}.tar.gz",
                     max_age_days=7)
        with tarfile.open(path) as tar:
            member = tar.extractfile("APKINDEX")
            assert member is not None
            parse_index(member.read(), repo, packages, provides)
    return packages, provides


def resolve(wanted: list[str], packages: dict, provides: dict) -> list[dict]:
    """Resolve package names + so: dependencies to a flat package list."""
    chosen: dict[str, dict] = {}
    queue = list(wanted)
    while queue:
        name = queue.pop(0)
        name = name.lstrip("!")
        if name.startswith("/"):
            continue  # e.g. /bin/sh: deliberately no shell in YadoOS
        for op in ("=", ">", "<", "~"):
            name = name.split(op)[0]
        pkg = packages.get(name) or provides.get(name)
        if pkg is None:
            raise SystemExit(f"package not found in Alpine {ALPINE_BRANCH} index: {name}")
        if pkg["P"] in chosen:
            continue
        chosen[pkg["P"]] = pkg
        queue.extend(pkg.get("D", "").split())
    return sorted(chosen.values(), key=lambda p: p["P"])


def download_package(pkg: dict) -> Path:
    filename = f"{pkg['P']}-{pkg['V']}.apk"
    url = f"{ALPINE_BASE}/{pkg['repo']}/{ARCH}/{filename}"
    size = int(pkg["S"]) if pkg.get("S", "").isdigit() else None
    return fetch(url, CACHE / filename, expected_size=size)


def extract_apk(apk: Path, dest: Path) -> None:
    """Extract an .apk (a tar.gz) into dest, skipping package metadata."""
    dest_abs = dest.resolve()
    with tarfile.open(apk) as tar:
        for member in tar.getmembers():
            name = member.name
            if name.startswith("."):
                continue  # .PKGINFO, .SIGN.*, install scripts
            # Reject path traversal: absolute names or ".." escaping
            # dest (a poisoned mirror must not write outside the
            # staging root). Symlink targets may be absolute (they
            # are rootfs-absolute by design) but writing *through*
            # a symlinked dir must stay inside dest.
            rel = Path(name)
            if rel.is_absolute() or ".." in rel.parts:
                raise SystemExit(f"unsafe path in {apk.name}: {name!r}")
            target = dest / name
            parent_real = target.parent.resolve()
            if parent_real != dest_abs and dest_abs not in parent_real.parents:
                raise SystemExit(f"path escapes dest in {apk.name}: {name!r}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, member.mode)
            elif member.issym():
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    target.unlink()
                os.symlink(member.linkname, target)
            elif member.islnk():
                if Path(member.linkname).is_absolute() or ".." in Path(member.linkname).parts:
                    raise SystemExit(f"unsafe hardlink in {apk.name}: {member.linkname!r}")
                target.parent.mkdir(parents=True, exist_ok=True)
                source = dest / member.linkname
                if target.exists():
                    target.unlink()
                if source.exists():
                    os.link(source, target)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                data = tar.extractfile(member)
                assert data is not None
                with open(target, "wb") as out:
                    shutil.copyfileobj(data, out)
                os.chmod(target, member.mode)


def ensure_musl_sysroot() -> Path:
    """Alpine musl-dev headers, needed to compile ring (rustls crypto)
    for the musl target with clang. Cached under build/musl-sysroot."""
    sysroot = BUILD / "musl-sysroot"
    if (sysroot / "usr/include/stdio.h").exists():
        return sysroot
    packages, provides = load_indexes()
    pkgs = resolve(["musl-dev"], packages, provides)
    print("  fetching musl-dev headers for ring/musl build")
    if sysroot.exists():
        shutil.rmtree(sysroot)
    sysroot.mkdir(parents=True)
    for pkg in pkgs:  # musl + musl-dev (headers and crt files)
        extract_apk(download_package(pkg), sysroot)
    return sysroot


def build_rust_binary() -> Path:
    binary = ROOT / "target/x86_64-unknown-linux-musl/release/yadoos"
    if "--no-cargo" in sys.argv and binary.exists():
        print("  reusing existing Rust binary (--no-cargo)")
        return binary
    cargo = shutil.which("cargo") or str(Path.home() / ".cargo/bin/cargo")
    print("  cargo build --release --target x86_64-unknown-linux-musl")
    # ring (rustls crypto for the HTTPS Web GUI) compiles C for musl:
    # clang with the Alpine musl-dev sysroot headers.
    sysroot = ensure_musl_sysroot()
    env = dict(os.environ)
    env["CC_x86_64_unknown_linux_musl"] = shutil.which("clang") or "clang"
    env["CFLAGS_x86_64_unknown_linux_musl"] = (
        f"--target=x86_64-linux-musl --sysroot={sysroot} "
        f"-isystem {sysroot}/usr/include"
    )
    env.setdefault("CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER", "rust-lld")
    subprocess.run(
        [cargo, "build", "--release", "--target", "x86_64-unknown-linux-musl"],
        cwd=ROOT,
        check=True,
        env=env,
    )
    return binary


def write_cpio_gz(rootfs: Path, dest: Path) -> None:
    """Write a newc-format cpio archive, zstd-compressed. No external cpio."""
    entries: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(rootfs):
        dirnames.sort()
        for name in sorted(dirnames + filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(rootfs).as_posix()
            entries.append((full, rel))
    entries.sort(key=lambda e: e[1])

    out = io.BytesIO()
    ino = 1
    for full, rel in entries:
        st = full.lstat()
        if full.is_symlink():
            data = os.readlink(full).encode()
            mode = 0o120777
        elif full.is_dir():
            data = b""
            mode = 0o040000 | (st.st_mode & 0o7777)
        else:
            data = full.read_bytes()
            mode = 0o100000 | (st.st_mode & 0o7777)
        name_bytes = rel.encode() + b"\0"
        header = (
            b"070701"
            + b"".join(
                f"{value:08x}".encode()
                for value in (
                    ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0,
                    len(name_bytes), 0,
                )
            )
        )
        out.write(header)
        out.write(name_bytes)
        out.write(b"\0" * ((4 - (110 + len(name_bytes)) % 4) % 4))
        out.write(data)
        out.write(b"\0" * ((4 - len(data) % 4) % 4))
        ino += 1
    # Trailer
    name_bytes = b"TRAILER!!!\0"
    header = b"070701" + b"".join(
        f"{value:08x}".encode()
        for value in (0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(name_bytes), 0)
    )
    out.write(header)
    out.write(name_bytes)
    out.write(b"\0" * ((4 - (110 + len(name_bytes)) % 4) % 4))

    dest.parent.mkdir(parents=True, exist_ok=True)
    # zstd (kernel CONFIG_RD_ZSTD=y), not gzip: with MAME
    # bundled the gzip initramfs is ~305MiB, which exceeds the
    # 256MiB per-entry limit older YadoOS update code enforces,
    # so v0.10.0 could never apply the v0.11.0 update. zstd -19
    # brings it under that limit. The file name stays
    # initramfs.cpio.gz; the kernel detects compression by magic.
    zstd = shutil.which("zstd")
    if not zstd:
        raise SystemExit("zstd not found (needed for initramfs compression)")
    proc = subprocess.run(
        [zstd, "-T0", "-19", "-q", "-c"],
        input=out.getvalue(), capture_output=True)
    if proc.returncode != 0:
        raise SystemExit(f"zstd initramfs compression failed: {proc.stderr[:200]}")
    dest.write_bytes(proc.stdout)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def norm_module(name: str) -> str:
    return name.removesuffix(".ko").replace("-", "_")


def extract_kernel(kernel_apk: Path) -> tuple[str, list[str]]:
    """Kernel image + dependency closure of MODULE_SEEDS into the rootfs.

    Modules are stored decompressed under lib/modules/<kver>/ with a
    filtered modules.dep / modules.alias, which our init parses for
    modalias-based autoloading on arbitrary hardware.
    """
    with tarfile.open(kernel_apk) as tar:
        members = {m.name: m for m in tar.getmembers() if m.isfile()}
        dep_member = next(
            name for name in members
            if name.startswith("lib/modules/") and name.endswith("/modules.dep")
        )
        kver = dep_member.split("/")[2]
        prefix = f"lib/modules/{kver}/"
        dep_text = tar.extractfile(members[dep_member]).read().decode()
        alias_text = tar.extractfile(members[prefix + "modules.alias"]).read().decode()

        deps: dict[str, list[str]] = {}
        for line in dep_text.splitlines():
            if ":" not in line:
                continue
            path, rest = line.split(":", 1)
            deps[path.strip()] = rest.split()

        by_name: dict[str, str] = {}
        for path in deps:
            by_name.setdefault(norm_module(path.rsplit("/", 1)[-1].removesuffix(".gz")), path)

        closure: set[str] = set()
        stack: list[str] = []
        missing = []
        for seed in MODULE_SEEDS:
            path = by_name.get(norm_module(seed))
            if path is None:
                missing.append(seed)
            else:
                stack.append(path)
        if missing:
            raise SystemExit(f"seed modules not in {KERNEL_PACKAGE}: {missing}")
        while stack:
            path = stack.pop()
            if path in closure:
                continue
            closure.add(path)
            stack.extend(deps.get(path, []))

        # Kernel image
        data = tar.extractfile(members["boot/vmlinuz-lts"])
        assert data is not None
        with open(BUILD / "vmlinuz", "wb") as out:
            shutil.copyfileobj(data, out)

        # Modules, decompressed, keeping their relative paths
        names = []
        total = 0
        for rel in sorted(closure):
            member = members[prefix + rel]
            data = tar.extractfile(member)
            assert data is not None
            raw = gzip.decompress(data.read())
            dest = ROOTFS / "lib/modules" / kver / rel.removesuffix(".gz")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
            total += len(raw)
            names.append(norm_module(rel.rsplit("/", 1)[-1].removesuffix(".gz")))

        # Filtered modules.dep / modules.alias for the init autoloader
        module_dir = ROOTFS / "lib/modules" / kver
        dep_lines = [
            line.replace(".ko.gz", ".ko")
            for line in dep_text.splitlines()
            if ":" in line and line.split(":", 1)[0].strip() in closure
        ]
        (module_dir / "modules.dep").write_text("\n".join(dep_lines) + "\n")
        name_set = set(names)
        alias_lines = [
            line for line in alias_text.splitlines()
            if len(line.split()) == 3 and norm_module(line.split()[2]) in name_set
        ]
        (module_dir / "modules.alias").write_text("\n".join(alias_lines) + "\n")
        # UGREEN CM648 (RTL8156BG) must match r8152 by modalias.
        if not any("v0BDAp8156" in line and line.endswith("r8152")
                   for line in alias_lines):
            raise SystemExit("modalias usb:v0BDAp8156 -> r8152 missing")

    print(f"  kernel {kver}: {len(names)} modules ({total:,} bytes decompressed), "
          f"{len(alias_lines)} modalias patterns")
    return kver, sorted(names)


def extract_bootloader(pkg: dict) -> Path:
    staging = BUILD / "bootloader-pkg"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    extract_apk(download_package(pkg), staging)
    efi = staging / "usr/lib/systemd/boot/efi/systemd-bootx64.efi"
    if not efi.exists():
        raise SystemExit(f"systemd-boot EFI binary not found in {pkg['P']}")
    return efi


def run_tool(argv: list[str], **kwargs) -> None:
    if shutil.which(argv[0]) is None:
        raise SystemExit(
            f"required build tool not found: {argv[0]} "
            "(install dosfstools, mtools and e2fsprogs)"
        )
    subprocess.run(argv, check=True, **kwargs)


def make_fat_image(staging: Path, label: str, mib: int, dest: Path) -> None:
    with open(dest, "wb") as fh:
        fh.truncate(mib * 1024 * 1024)
    fat_bits = "32" if mib >= 64 else "12"
    run_tool(["mkfs.vfat", "-F", fat_bits, "-n", label, str(dest)],
             stdout=subprocess.DEVNULL)
    env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
    for entry in sorted(staging.iterdir()):
        run_tool(["mcopy", "-i", str(dest), "-s", str(entry), "::/"], env=env)


def make_ext4_image(staging: Path, label: str, mib: int, dest: Path) -> None:
    with open(dest, "wb") as fh:
        fh.truncate(mib * 1024 * 1024)
    run_tool(["mkfs.ext4", "-q", "-F", "-L", label, "-d", str(staging), str(dest)],
             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# GPT type GUIDs
GPT_ESP = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
GPT_BASIC_DATA = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
GPT_LINUX_FS = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"


def write_disk_image(partitions: list[tuple[Path, str, str]], dest: Path,
                     disk_guid: uuid.UUID | None = None) -> None:
    """Assemble a GPT disk image from partition image files.

    partitions: list of (image file, GPT type GUID, partition name).
    Partitions are 1 MiB aligned in the given order.
    """
    sector = 512
    align = 2048  # sectors (1 MiB)
    layout = []
    start = align
    for path, type_guid, name in partitions:
        sectors = path.stat().st_size // sector
        layout.append((path, type_guid, name, start, start + sectors - 1))
        start += sectors
        start = (start + align - 1) // align * align
    total_sectors = start + align  # room for the backup GPT

    entries = b""
    for _path, type_guid, name, first, last in layout:
        # Per-build random GUIDs (audit v0.5.3 B-M12): deterministic
        # GUIDs made every shipped image share one disk identity.
        unique = uuid.uuid4()
        entries += (
            uuid.UUID(type_guid).bytes_le
            + unique.bytes_le
            + struct.pack("<QQQ", first, last, 0)
            + name.encode("utf-16-le").ljust(72, b"\0")
        )
    entries = entries.ljust(128 * 128, b"\0")
    entries_crc = binascii.crc32(entries) & 0xFFFFFFFF
    if disk_guid is None:
        disk_guid = uuid.uuid4()

    def header(my_lba: int, alt_lba: int, entries_lba: int) -> bytes:
        head = struct.pack(
            "<8sIIIIQQQQ16sQIII",
            b"EFI PART", 0x00010000, 92, 0, 0,
            my_lba, alt_lba, 34, total_sectors - 34,
            disk_guid.bytes_le, entries_lba, 128, 128, entries_crc,
        )
        crc = binascii.crc32(head) & 0xFFFFFFFF
        head = head[:16] + struct.pack("<I", crc) + head[20:]
        return head.ljust(sector, b"\0")

    # Protective MBR
    mbr = bytearray(sector)
    mbr[446 + 4] = 0xEE
    struct.pack_into("<II", mbr, 446 + 8, 1, min(total_sectors - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xaa"

    with open(dest, "wb") as img:
        img.truncate(total_sectors * sector)
        img.seek(0)
        img.write(mbr)
        img.seek(sector)
        img.write(header(1, total_sectors - 1, 2))
        img.seek(2 * sector)
        img.write(entries)
        for path, _guid, _name, first, _last in layout:
            img.seek(first * sector)
            with open(path, "rb") as part:
                # Skip all-zero chunks so the image stays sparse on disk
                # (logical size is unchanged; zip/gz compress it anyway).
                while True:
                    chunk = part.read(1024 * 1024)
                    if not chunk:
                        break
                    if chunk.count(0) == len(chunk):
                        img.seek(len(chunk), io.SEEK_CUR)
                    else:
                        img.write(chunk)
        img.seek((total_sectors - 33) * sector)
        img.write(entries)
        img.seek((total_sectors - 1) * sector)
        img.write(header(total_sectors - 1, 1, total_sectors - 33))


ESP_README = """YadoOS (宿OS) v{version} ブートパーティション (ESP)
================================================

このパーティションにはブートローダー (systemd-boot) と A/B 2スロット
(slots/a, slots/b) のLinuxカーネル・initramfs が入っています。
更新は非アクティブ側スロットに書かれ、失敗時は自動で戻ります。
通常は触る必要はありません。

VMディスク・テンプレート・設定 (yadoos.conf) は YADODATA
パーティション (ext4、Windowsからは見えません) にあります。
OS更新はこのパーティションに一切触れません。

実機で起動しない場合は、BIOS/UEFI設定で Secure Boot をオフにし、
ブートメニューからこのUSB/ディスクを選んでください。起動メニューで
"fallback (noapic)" を選ぶと、割り込みまわりの相性問題を避けられます。
"""

DATA_README = """YadoOS データパーティション (YADODATA, ext4)
/data にマウントされます。yadoos.conf (宣言的設定: ホスト+VM+
テンプレート定義)、vms/<VM ID>/disk.qcow2 (VMディスク)、
templates/ (テンプレート)、iso/ (ISOイメージ)、tls/ (証明書) が
保存されます。OSのA/B更新はこのパーティションに触れません。
Web GUI (本体画面のPINでログイン) から管理できます。
"""


def build_disk_image(kernel: Path, initramfs: Path, bootloader: Path) -> Path:
    staging = BUILD / "image-staging"
    if staging.exists():
        shutil.rmtree(staging)
    esp = staging / "esp"
    (esp / "EFI/BOOT").mkdir(parents=True)
    (esp / "loader/entries").mkdir(parents=True)
    (esp / "slots/a").mkdir(parents=True)
    (esp / "yadoos").mkdir(parents=True)
    shutil.copy2(bootloader, esp / "EFI/BOOT/BOOTX64.EFI")
    shutil.copy2(kernel, esp / "slots/a/vmlinuz")
    shutil.copy2(initramfs, esp / "slots/a/initramfs.cpio.gz")
    (esp / "slots/a/version.txt").write_text(VERSION + "\n")
    (esp / "yadoos/update-state.conf").write_text(
        f"current=a\nprevious=\npending=\ntries=0\nversion_a={VERSION}\nversion_b=\nlast_result=\n"
    )
    (esp / "loader/loader.conf").write_text(
        "timeout 0\ndefault yadoos-a.conf\nconsole-mode max\n"
    )
    disk_guid = uuid.uuid4()
    base_options = ("console=tty0 console=ttyS0,115200 quiet loglevel=3 "
                    "intel_iommu=on amd_iommu=on iommu=pt "
                    "kvm-intel.nested=1 kvm-amd.nested=1 "
                    f"yadoos.disk={disk_guid}")
    (esp / "loader/entries/yadoos-a.conf").write_text(
        f"title YadoOS v{VERSION} (slot A)\n"
        "linux /slots/a/vmlinuz\n"
        "initrd /slots/a/initramfs.cpio.gz\n"
        f"options {base_options} yadoos.slot=a\n"
    )
    # Fallback for machines with IO-APIC/timer trouble and odd firmware.
    (esp / "loader/entries/yadoos-fallback.conf").write_text(
        f"title YadoOS v{VERSION} fallback (noapic)\n"
        "linux /slots/a/vmlinuz\n"
        "initrd /slots/a/initramfs.cpio.gz\n"
        f"options {base_options} noapic yadoos.slot=a\n"
    )
    # Text-console entry: no GUI (headless / odd displays).
    (esp / "loader/entries/yadoos-nogui.conf").write_text(
        f"title YadoOS v{VERSION} nogui (text console)\n"
        "linux /slots/a/vmlinuz\n"
        "initrd /slots/a/initramfs.cpio.gz\n"
        f"options {base_options} yadoos.nogui yadoos.slot=a\n"
    )
    (esp / "README.txt").write_text(ESP_README.format(version=VERSION))

    data = staging / "data"
    data.mkdir(parents=True)
    (data / "README-data.txt").write_text(DATA_README)

    esp_img = staging / "esp.img"
    data_img = staging / "data.img"
    make_fat_image(esp, ESP_LABEL, ESP_MIB, esp_img)
    make_ext4_image(data, DATA_LABEL, DATA_MIB, data_img)

    image = BUILD / f"yadoos-v{VERSION}.img"
    write_disk_image(
        [(esp_img, GPT_ESP, "ESP"),
         (data_img, GPT_LINUX_FS, "data")],
        image,
        disk_guid=disk_guid,
    )
    return image


# ------------------------------------------------------------- ISO image ----
#
# Hybrid ISO: one file that boots as CD-ROM (El Torito, UEFI +
# legacy BIOS), as a DD-written USB stick (isohybrid GPT + ESP
# partition + GRUB hybrid MBR), via Rufus (DD mode preferred;
# ISO mode extracts the same tree and finds isolinux/BOOTX64.EFI),
# balenaEtcher, dd, or Ventoy (the .iso as a file). The ISO boots
# the live/installer environment with yadoos.live=1: /data is
# tmpfs, the GUI/Web GUI banner says so, and the installer
# installs systemd-boot + A/B slots from the payload below to a
# target disk (boot medium excluded by src/installer.rs).

ISO_TOOL_PACKAGES = [
    # Explicit list (not full dependency resolution): only the
    # binaries/modules/libraries grub-mkimage and xorriso need.
    # Full resolution would drag in efibootmgr/busybox/mkinitfs.
    "xorriso", "libisoburn", "libburn", "libisofs", "acl-libs",
    "zlib", "libedit", "libncursesw", "ncurses-terminfo-base",
    "grub", "grub-efi", "grub-bios", "syslinux", "musl",
    "device-mapper-libs", "xz-libs",
]

ISO_README = """YadoOS (宿OS) v{version} ISOイメージ
====================================

UEFI / レガシーBIOS両対応のハイブリッドISOです。CD/DVDに焼く、
Rufus（DDモード推奨）/ balenaEtcher / dd でUSBメモリに書く、
VentoyのUSBにファイルとして置く、のいずれでも起動できます。
Secure Boot はオフにしてください。

ISOから起動するとライブモードになります:
「ライブモード：再起動で消えます、インストールしてください」
VM・設定はRAMのみで、再起動で消えます。本体GUIまたはWeb GUIの
インストーラーで内蔵ディスクへインストールしてください
（起動に使ったCD/USB自体はインストール先から除外されます）。
インストール先は全消去されます。

恒常的に使うディスクイメージは yadoos-v{version}.img、
WindowsでQEMU試用する場合はスターターzipを使ってください。
"""

# Prefer the versioned volume label so another YadoOS medium on the
# same machine is not picked by the marker-file search; fall back to
# the marker file for Rufus ISO-mode extractions (no label).
GRUB_EARLY_CFG = """search --no-floppy --label YADOOS_{label} --set=root
if [ -z "$root" ]; then
  search --no-floppy --file --set=root /YADOOS-ISO.TXT
fi
set prefix=($root)/boot/grub
configfile /boot/grub/grub.cfg
""".replace("{label}", VERSION.replace(".", "_"))


def ensure_iso_tools(packages: dict) -> Path:
    root = BUILD / "iso-hosttools"
    stamp = root / ".stamp"
    want = "\n".join(
        f"{name} {packages[name]['V']}" for name in ISO_TOOL_PACKAGES
    )
    if stamp.exists() and stamp.read_text() == want \
            and (root / "usr/bin/xorriso").exists() \
            and (root / "usr/bin/grub-mkimage").exists():
        return root
    print("  fetching ISO build tools (xorriso + GRUB + syslinux) from Alpine")
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    for name in ISO_TOOL_PACKAGES:
        extract_apk(download_package(packages[name]), root)
    stamp.write_text(want)
    return root


def run_musl_tool(tools: Path, exe: str, argv: list[str]) -> None:
    loader = tools / "lib/ld-musl-x86_64.so.1"
    libpath = f"{tools}/usr/lib:{tools}/lib"
    subprocess.run(
        [str(loader), "--library-path", libpath, str(tools / exe), *argv],
        check=True,
    )


def build_iso(kernel: Path, initramfs: Path, bootloader: Path,
              packages: dict) -> Path:
    tools = ensure_iso_tools(packages)
    staging = BUILD / "iso-staging"
    if staging.exists():
        shutil.rmtree(staging)
    iso_root = staging / "root"
    for d in ("EFI/BOOT", "yadoos", "slots/a", "loader/entries",
              "boot/grub", "isolinux"):
        (iso_root / d).mkdir(parents=True)
    base_options = ("console=tty0 console=ttyS0,115200 quiet loglevel=3 "
                    "intel_iommu=on amd_iommu=on iommu=pt "
                    "kvm-intel.nested=1 kvm-amd.nested=1 "
                    "yadoos.slot=a yadoos.live=1")
    (iso_root / "YADOOS-ISO.TXT").write_text(
        f"YadoOS ISO\nversion={VERSION}\n"
        "ライブモードで起動します。インストールは本体GUI/Web GUIの"
        "インストーラーから行ってください。\n"
    )
    (iso_root / "README.txt").write_text(ISO_README.format(version=VERSION))
    shutil.copy2(kernel, iso_root / "slots/a/vmlinuz")
    shutil.copy2(initramfs, iso_root / "slots/a/initramfs.cpio.gz")
    (iso_root / "slots/a/version.txt").write_text(VERSION + "\n")
    # systemd-boot is the installed disk's bootloader; the ISO
    # itself boots GRUB (UEFI+BIOS from one payload), so the
    # installer copies this file to EFI/BOOT/BOOTX64.EFI.
    shutil.copy2(bootloader, iso_root / "yadoos/BOOTX64.EFI")
    (iso_root / "yadoos/update-state.conf").write_text(
        f"current=a\nprevious=\npending=\ntries=0\nversion_a={VERSION}\nversion_b=\nlast_result=\n"
    )
    (iso_root / "loader/loader.conf").write_text(
        "timeout 0\ndefault yadoos-a.conf\nconsole-mode max\n"
    )
    for name, title, extra in (
        ("yadoos-a", f"YadoOS v{VERSION} live/installer (slot A)", ""),
        ("yadoos-fallback", f"YadoOS v{VERSION} live fallback (noapic)", " noapic"),
        ("yadoos-nogui", f"YadoOS v{VERSION} live nogui (text console)", " yadoos.nogui"),
    ):
        (iso_root / f"loader/entries/{name}.conf").write_text(
            f"title {title}\nlinux /slots/a/vmlinuz\n"
            "initrd /slots/a/initramfs.cpio.gz\n"
            f"options {base_options}{extra}\n"
        )
    # GRUB must switch GOP/VBE to the panel's best mode itself:
    # with terminal_output console (v0.5.6 EFI path) the firmware
    # default 800x600 was handed to the kernel even on a 1080p
    # monitor (NS100Ti photo). gfxterm + explicit mode list +
    # gfxpayload=keep passes the chosen mode to efifb/simpledrm.
    grub_font = tools / "usr/share/grub/unicode.pf2"
    (iso_root / "boot/grub/fonts").mkdir(parents=True, exist_ok=True)
    shutil.copy2(grub_font, iso_root / "boot/grub/fonts/unicode.pf2")
    # Hidden menu: no black/white GRUB flash at boot. Holding
    # Shift/Esc during the 1s hidden window shows the menu for
    # fallback/nogui recovery. gfxmode list keeps 1080p.
    (iso_root / "boot/grub/grub.cfg").write_text(f"""set timeout_style=hidden
set timeout=1
set default=0
insmod all_video
insmod gfxterm
insmod font
if loadfont /boot/grub/fonts/unicode.pf2; then
  set gfxmode=1920x1080x32,1680x1050x32,1600x900x32,1440x900x32,1366x768x32,1280x1024x32,1280x800x32,1024x768x32,auto
  terminal_output gfxterm
fi
set gfxpayload=keep
menuentry "YadoOS v{VERSION} live/installer" {{
  linux /slots/a/vmlinuz {base_options}
  initrd /slots/a/initramfs.cpio.gz
}}
menuentry "YadoOS v{VERSION} live fallback (noapic)" {{
  linux /slots/a/vmlinuz {base_options} noapic
  initrd /slots/a/initramfs.cpio.gz
}}
menuentry "YadoOS v{VERSION} live nogui (text console)" {{
  linux /slots/a/vmlinuz {base_options} yadoos.nogui
  initrd /slots/a/initramfs.cpio.gz
}}
""")
    # isolinux fallback for Rufus ISO-mode extraction (the El
    # Torito BIOS image itself is GRUB, below).
    syslinux = tools / "usr/share/syslinux"
    shutil.copy2(syslinux / "isolinux.bin", iso_root / "isolinux/isolinux.bin")
    shutil.copy2(syslinux / "ldlinux.c32", iso_root / "isolinux/ldlinux.c32")
    (iso_root / "isolinux/isolinux.cfg").write_text(f"""DEFAULT yadoos
PROMPT 0
TIMEOUT 10
LABEL yadoos
  KERNEL /slots/a/vmlinuz
  APPEND initrd=/slots/a/initramfs.cpio.gz {base_options}
LABEL fallback
  KERNEL /slots/a/vmlinuz
  APPEND initrd=/slots/a/initramfs.cpio.gz {base_options} noapic
LABEL nogui
  KERNEL /slots/a/vmlinuz
  APPEND initrd=/slots/a/initramfs.cpio.gz {base_options} yadoos.nogui
""")
    early = staging / "grub-early.cfg"
    early.write_text(GRUB_EARLY_CFG)
    run_musl_tool(tools, "usr/bin/grub-mkimage", [
        "-O", "x86_64-efi",
        "-d", str(tools / "usr/lib/grub/x86_64-efi"),
        "-o", str(iso_root / "EFI/BOOT/BOOTX64.EFI"),
        "-p", "/boot/grub",
        "-c", str(early),
        "part_gpt", "part_msdos", "iso9660", "fat", "exfat", "ntfs",
        "search", "configfile", "normal", "linux", "echo", "test",
        "all_video", "gfxterm", "font", "minicmd", "reboot", "halt",
    ])
    run_musl_tool(tools, "usr/bin/grub-mkimage", [
        "-O", "i386-pc-eltorito",
        "-d", str(tools / "usr/lib/grub/i386-pc"),
        "-o", str(iso_root / "boot/grub/bios.img"),
        "-p", "/boot/grub",
        "-c", str(early),
        "biosdisk", "iso9660", "part_gpt", "part_msdos", "fat",
        "exfat", "ntfs", "search", "configfile", "normal", "linux16",
        "echo", "test", "all_video", "gfxterm", "font", "vbe", "vga",
        "minicmd", "reboot", "halt",
    ])
    # Appended ESP partition for UEFI boot from USB (DD/hybrid):
    # GRUB + marker only; the payload stays in the ISO9660 part.
    efi_staging = staging / "efi-part"
    (efi_staging / "EFI/BOOT").mkdir(parents=True)
    shutil.copy2(iso_root / "EFI/BOOT/BOOTX64.EFI",
                 efi_staging / "EFI/BOOT/BOOTX64.EFI")
    shutil.copy2(iso_root / "YADOOS-ISO.TXT", efi_staging / "YADOOS-ISO.TXT")
    efi_img = staging / "efi.img"
    make_fat_image(efi_staging, "YADOOSISO", 8, efi_img)
    iso = BUILD / f"yadoos-v{VERSION}.iso"
    if iso.exists():
        iso.unlink()
    run_musl_tool(tools, "usr/bin/xorriso", [
        "-as", "mkisofs",
        "-iso-level", "3",
        "-full-iso9660-filenames",
        "-volid", f"YADOOS_{VERSION.replace('.', '_')}",
        "-appid", "YadoOS",
        "-publisher", "YadoOS",
        "-b", "boot/grub/bios.img",
        "-no-emul-boot", "-boot-load-size", "4", "-boot-info-table",
        "--grub2-boot-info",
        "--grub2-mbr", str(tools / "usr/lib/grub/i386-pc/boot_hybrid.img"),
        "-append_partition", "2", "0xef", str(efi_img),
        "-eltorito-alt-boot",
        "-e", "--interval:appended_partition_2:all::",
        "-no-emul-boot",
        "-isohybrid-gpt-basdat",
        "-o", str(iso),
        str(iso_root),
    ])
    print(f"  iso:       {iso} ({iso.stat().st_size:,} bytes) "
          f"sha256={sha256(iso)}")
    return iso


def find_ovmf() -> tuple[Path, Path] | None:
    """Locate OVMF firmware to bundle in the Windows starter (so the
    starter boots the disk image under UEFI without depending on the
    exact QEMU install layout)."""
    candidates = [
        (Path("/usr/share/OVMF/OVMF_CODE_4M.fd"), Path("/usr/share/OVMF/OVMF_VARS_4M.fd")),
        (Path.home() / "workspace/.tools-root/usr/share/OVMF/OVMF_CODE_4M.fd",
         Path.home() / "workspace/.tools-root/usr/share/OVMF/OVMF_VARS_4M.fd"),
        (Path("/usr/share/OVMF/OVMF_CODE.fd"), Path("/usr/share/OVMF/OVMF_VARS.fd")),
        (Path("/usr/share/edk2/x64/OVMF_CODE.fd"), Path("/usr/share/edk2/x64/OVMF_VARS.fd")),
    ]
    env_dir = os.environ.get("YADOOS_OVMF_DIR")
    if env_dir:
        candidates.insert(0, (Path(env_dir) / "OVMF_CODE.fd",
                              Path(env_dir) / "OVMF_VARS.fd"))
    for code, vars_template in candidates:
        if code.exists() and vars_template.exists():
            return code, vars_template
    return None


def decompress_firmware() -> None:
    """Alpine ships NIC firmware zstd-compressed (*.fw.zst). The
    kernel only reads those with CONFIG_FW_LOADER_COMPRESS_ZSTD,
    which we cannot assume for every driver path (r8152 requests
    rtl_nic/rtl8156b-2.fw for the RTL8156BG in e.g. UGREEN CM648).
    Ship plain .fw files so firmware loading always works."""
    fw_root = ROOTFS / "lib/firmware"
    count = 0
    for zst in sorted(fw_root.rglob("*.zst")):
        plain = zst.with_suffix("")  # strip .zst -> *.fw / *.bin
        if zst.is_symlink():
            target = zst.resolve()
            if not target.exists():
                zst.unlink()  # dangling link in the package
                continue
            # Decompress the real file; link the plain name to it.
            plain_target = target.with_suffix("")
            if not plain_target.exists():
                subprocess.run(["zstd", "-d", "-f", "-q", str(target),
                                "-o", str(plain_target)], check=True)
                count += 1
            zst.unlink()
            if not plain.exists():
                plain.symlink_to(plain_target.relative_to(zst.parent)
                                 if plain_target.parent == zst.parent
                                 else plain_target)
            continue
        subprocess.run(["zstd", "-d", "-f", "-q", str(zst), "-o", str(plain)],
                       check=True)
        zst.unlink()
        count += 1
    print(f"  firmware: decompressed {count} files to plain .fw")
    prune_firmware(fw_root)
    # Fail loudly if the CM648 / RTL8156BG path ever regresses.
    for required in ("rtl_nic/rtl8156b-2.fw", "rtl_nic/rtl8156a-2.fw",
                     "rtl_nic/rtl8153b-2.fw", "tigon/tg3.bin",
                     "bnx2/bnx2-mips-09-6.2.1b.fw"):
        if not (fw_root / required).exists():
            raise SystemExit(f"required NIC firmware missing: {required}")


def prune_firmware(fw_root: Path) -> None:
    """Keep only firmware for the bundled NIC drivers. Some Alpine
    firmware packages (notably -other and -qed) carry megabytes for
    unrelated hardware; the initramfs is RAM-resident."""
    keep_dirs = {"rtl_nic", "tigon", "bnx2", "bnx2x", "cxgb4", "qed",
                 "bnxt", "tehuti", "kaweth"}
    keep_files = ("ql2500_fw.bin", "ql2400_fw.bin", "e100/d102e_ucode.bin",
                  "e100/d101s_ucode.bin", "e100/d101m_ucode.bin")
    removed = 0
    if not fw_root.exists():
        return
    for entry in list(fw_root.iterdir()):
        if entry.is_dir() and entry.name in keep_dirs:
            continue
        if entry.is_file() and entry.name in keep_files:
            continue
        if entry.is_dir() and entry.name == "e100":
            continue
        removed += sum(f.stat().st_size for f in entry.rglob("*")
                       if f.is_file()) if entry.is_dir() else entry.stat().st_size
        if entry.is_dir():
            shutil.rmtree(entry, ignore_errors=True)
        else:
            entry.unlink(missing_ok=True)
    # qed/cxgb4 ship many firmware revisions; drivers request a
    # specific version, keep the newest of each family only.
    import re as _re
    def _ver(name):
        m = _re.search(r"-(\d+(?:\.\d+)+)\.bin$", name)
        return tuple(int(x) for x in m.group(1).split(".")) if m else ()
    for sub, prefixes in (("qed", ("qed_init_values_zipped-", "qed_init_values-")),
                          ("cxgb4", ("t4fw-", "t5fw-", "t6fw-"))):
        d = fw_root / sub
        if not d.exists():
            continue
        for prefix in prefixes:
            files = sorted(d.glob(prefix + "*.bin"), key=lambda f: _ver(f.name))
            for old in files[:-1]:
                removed += old.stat().st_size
                old.unlink()
    total = sum(f.stat().st_size for f in fw_root.rglob("*") if f.is_file())
    print(f"  firmware: kept {total:,} bytes, pruned {removed:,} bytes")


def extract_mame() -> None:
    """FM TOWNS guest engine (v0.11.0): MAME binary only.

    Fetches the pinned edge/testing apk (SHA-256 checked) and
    extracts usr/bin/mame into the rootfs. mame-data (hash/
    language/artwork, ~120MB installed) is deliberately not
    bundled: YadoOS runs MAME headless with -skip_gameinfo and
    a Lua bridge, and ROMs/media are user-supplied.
    """
    apk = fetch(MAME_APK_URL, CACHE / "mame-0.285-r2.apk")
    digest = sha256(apk)
    if digest != MAME_APK_SHA256:
        raise SystemExit(
            f"mame apk sha256 mismatch: {digest} != {MAME_APK_SHA256} "
            "(edge rolled; bump MAME_APK_URL/SHA256 together)")
    with tarfile.open(apk) as tar:
        member = tar.getmember("usr/bin/mame")
        data = tar.extractfile(member)
        assert data is not None
        dest = ROOTFS / "usr/bin/mame"
        dest.parent.mkdir(parents=True, exist_ok=True)
        with open(dest, "wb") as out:
            shutil.copyfileobj(data, out)
        os.chmod(dest, 0o755)
    build_mame_stubs()
    print(f"  mame {MAME_VERSION} (fmtowns): {dest.stat().st_size:,} bytes")


# Symbols MAME imports from libGL/libpulse (nm -D on 0.285).
# Headless operation never calls them; the stubs exist only so
# the musl loader can resolve DT_NEEDED without Mesa/LLVM or
# PulseAudio/GStreamer in the RAM-resident initramfs.
MAME_GL_SYMBOLS = (
    "glBegin glBindTexture glBlendFunc glClear glClearColor "
    "glClearDepth glColor4f glDeleteTextures glDepthFunc "
    "glDisable glDisableClientState glDrawArrays glEnable "
    "glEnableClientState glEnd glFinish glGenTextures glGetError "
    "glGetIntegerv glGetString glGetTexLevelParameteriv glHint "
    "glLineWidth glLoadIdentity glMatrixMode glOrtho glPixelStorei "
    "glPointSize glPopAttrib glPushAttrib glShadeModel "
    "glTexCoordPointer glTexImage2D glTexParameteri glTexSubImage2D "
    "glVertex2f glVertexPointer glViewport"
).split()
MAME_PULSE_SYMBOLS = (
    "pa_channel_position_to_pretty_string pa_context_connect "
    "pa_context_get_server_info pa_context_get_sink_info_by_index "
    "pa_context_get_sink_info_list pa_context_get_sink_input_info "
    "pa_context_get_source_info_by_index "
    "pa_context_get_source_info_list pa_context_get_state "
    "pa_context_new pa_context_set_state_callback "
    "pa_context_set_subscribe_callback pa_context_subscribe "
    "pa_context_unref pa_stream_begin_write "
    "pa_stream_connect_playback pa_stream_disconnect "
    "pa_stream_get_index pa_stream_get_state pa_stream_new "
    "pa_stream_set_state_callback pa_stream_set_write_callback "
    "pa_stream_unref pa_stream_write pa_strerror "
    "pa_sw_volume_to_dB pa_threaded_mainloop_free "
    "pa_threaded_mainloop_get_api pa_threaded_mainloop_lock "
    "pa_threaded_mainloop_new pa_threaded_mainloop_signal "
    "pa_threaded_mainloop_start pa_threaded_mainloop_unlock "
    "pa_threaded_mainloop_wait"
).split()


def build_mame_stubs() -> None:
    """Compile libGL.so.1 / libpulse.so.0 stubs for MAME.

    clang is already required (ring/musl build). The stubs are
    freestanding (-nostdlib): every symbol returns 0/NULL,
    glGetString returns an empty string. If a future MAME
    imports more symbols, the loader error names them and the
    lists above grow.
    """
    clang = shutil.which("clang") or "clang"
    work = BUILD / "mame-stubs"
    work.mkdir(parents=True, exist_ok=True)
    for soname, symbols, version in (
            ("libGL.so.1", MAME_GL_SYMBOLS, None),
            ("libpulse.so.0", MAME_PULSE_SYMBOLS, "PULSE_0")):
        src = work / (soname + ".c")
        lines = ["static const char empty[] = \"\";"]
        for sym in symbols:
            if sym == "glGetString":
                lines.append(
                    "const char *glGetString(unsigned n)"
                    "{ (void)n; return empty; }")
            else:
                lines.append(f"long {sym}(void) {{ return 0; }}")
        src.write_text("\n".join(lines) + "\n")
        argv = [clang, "--target=x86_64-linux-musl", "-shared",
                "-fPIC", "-nostdlib", "-O2",
                f"-Wl,-soname,{soname}"]
        if version:
            vs = work / (soname + ".ver")
            vs.write_text(version + " { global: " +
                          "; ".join(symbols) + "; };\n")
            argv.append(f"-Wl,--version-script={vs}")
        out = ROOTFS / "usr/lib" / soname
        out.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(argv + [str(src), "-o", str(out)], check=True)
        os.chmod(out, 0o755)


def prune_rootfs() -> None:
    """Drop everything QEMU/Alpine dragged in that YadoOS never uses:
    docs, man pages, locales, other-architecture firmware, GTK/SPICE
    UI modules, debug symbols. The initramfs is RAM-resident, so size
    is guest RAM we cannot use."""
    drop_dirs = [
        "usr/share/doc", "usr/share/man", "usr/share/info",
        "usr/share/locale", "usr/share/gtk-doc", "usr/share/aclocal",
        "usr/include", "usr/lib/cmake", "usr/lib/pkgconfig",
        "usr/share/pkgconfig",
    ]
    removed = 0
    for rel in drop_dirs:
        path = ROOTFS / rel
        if path.exists():
            removed += sum(f.stat().st_size for f in path.rglob("*") if f.is_file() and not f.is_symlink())
            shutil.rmtree(path, ignore_errors=True)
    # QEMU data: keep x86 firmware/keymaps, drop other-arch blobs.
    qemu_share = ROOTFS / "usr/share/qemu"
    keep_prefixes = ("bios", "vgabios", "efi-", "pxe-", "keymaps", "edk2-x86_64", "edk2-i386", "kvmvapic", "linuxboot", "multiboot", "optionrom", "sgabios", "trace-events",
                     # v0.8.0 guest-arch firmware
                     "edk2-aarch64", "edk2-arm", "edk2-loongarch64", "edk2-riscv",
                     "openbios", "slof", "skiboot", "pnv-pnor", "vof",
                     "hppa-firmware",
                     "palcode", "s390-ccw", "u-boot", "QEMU,", "qemu_vga",
                     "opensbi", "dtb")
    if qemu_share.exists():
        for entry in list(qemu_share.iterdir()):
            if entry.is_file() and not entry.name.startswith(keep_prefixes):
                removed += entry.stat().st_size
                entry.unlink()
    # QEMU loadable modules: keep accel (kvm/tcg), VNC UI, block/net
    # helpers and the virtio-vga display device the detailed
    # VM settings expose; drop GTK/SDL/SPICE-UI/audio/other-arch.
    qemu_lib = ROOTFS / "usr/lib/qemu"
    if qemu_lib.exists():
        for entry in list(qemu_lib.iterdir()):
            name = entry.name
            # audio-alsa and hw-usb-host stay: VM sound goes to the
            # host ALSA output, and USB passthrough needs usb-host.
            if "audio-alsa" in name or "hw-usb-host" in name:
                continue
            if any(tag in name for tag in ("ui-gtk", "ui-sdl", "ui-spice", "ui-dbus",
                                           "ui-curses", "ui-egl", "ui-opengl", "audio-",
                                           "chardev-spice",
                                           "block-rbd", "block-ssh", "block-nfs", "block-curl")):
                if entry.is_file():
                    removed += entry.stat().st_size
                    entry.unlink()
    # The virtio-vga subpackage drags in Mesa/LLVM/Wayland/X11/
    # GStreamer-plugin trees via package dependencies, but the
    # display module itself only needs libc/pixman. The initramfs is RAM-resident, so drop
    # the graphics stack that a headless VNC appliance never loads.
    # v0.11.0: MAME DT_NEEDEDs libGL/libX11/libfontconfig/
    # libfreetype (via SDL2_ttf) even though it runs headless
    # (SDL dummy video + software renderer, no GL context), so
    # those stay; the DRI/LLVM stack behind them still goes.
    drop_lib_prefixes = (
        "libLLVM", "libgallium", "libSPIRV", "libepoxy", "libgbm",
        "libEGL", "libGLES", "libwayland", "libXfixes",
        "libpango", "libatk", "libcairo", "libgdk", "libgtk",
        "libgstgl", "libvulkan", "libmesa", "libVkLayer",
    )
    usr_lib = ROOTFS / "usr/lib"
    if usr_lib.exists():
        for entry in list(usr_lib.iterdir()):
            if entry.is_file() and entry.name.startswith(drop_lib_prefixes):
                removed += entry.stat().st_size
                entry.unlink()
    for rel in ("usr/lib/girepository-1.0", "usr/lib/gstreamer-1.0",
                "usr/lib/dri", "usr/share/glvnd", "usr/share/drirc.d",
                "usr/libexec/gstreamer-1.0", "usr/share/gstreamer-1.0",
                "usr/share/X11", "usr/lib/sasl2"):
        path = ROOTFS / rel
        if path.exists():
            removed += sum(f.stat().st_size for f in path.rglob("*") if f.is_file() and not f.is_symlink())
            shutil.rmtree(path, ignore_errors=True)
    print(f"  pruned {removed:,} bytes of unused userland")


def main() -> None:
    BUILD.mkdir(parents=True, exist_ok=True)
    print(f"YadoOS v{VERSION} build (Alpine {ALPINE_BRANCH} packages)")

    print("[1/6] resolving packages")
    packages, provides = load_indexes()
    pkgs = resolve(PACKAGES, packages, provides)
    # Only the kernel image + modules are taken from linux-lts; its
    # package dependencies (initramfs tooling, all firmware) are not needed.
    kernel_pkg = packages[KERNEL_PACKAGE]
    bootloader_pkg = packages[BOOTLOADER_PACKAGE]
    firmware_pkgs = [packages[name] for name in FIRMWARE_PACKAGES]
    for pkg in pkgs:
        print(f"  {pkg['P']} {pkg['V']} ({pkg['repo']})")
    print(f"  {kernel_pkg['P']} {kernel_pkg['V']} ({kernel_pkg['repo']}) - kernel + drivers only")
    print(f"  {bootloader_pkg['P']} {bootloader_pkg['V']} - EFI binary only")
    for pkg in firmware_pkgs:
        print(f"  {pkg['P']} {pkg['V']} - NIC firmware")

    print("[2/6] downloading + extracting QEMU userland")
    if ROOTFS.exists():
        shutil.rmtree(ROOTFS)
    ROOTFS.mkdir(parents=True)
    for pkg in pkgs:
        extract_apk(download_package(pkg), ROOTFS)
    for pkg in firmware_pkgs:
        extract_apk(download_package(pkg), ROOTFS)
    extract_mame()
    decompress_firmware()
    # Init calls these exact paths; fail loudly if Alpine moves them.
    for tool in ("usr/bin/qemu-system-x86_64", "usr/bin/qemu-img",
                 "sbin/mkfs.fat", "sbin/mkfs.ext4",
                 *(f"usr/bin/qemu-system-{a}" for a in (
                     "aarch64", "arm", "ppc64", "ppc", "sparc64", "sparc",
                     "riscv64", "mips64", "mips", "s390x", "alpha",
                     "m68k", "loongarch64",
                     "i386", "riscv32", "mipsel", "mips64el", "hppa",
                     "sh4", "microblaze", "xtensa", "rx", "tricore",
                     "avr", "hexagon", "or1k")),
                 "usr/share/qemu/openbios-sparc64",
                 "usr/share/qemu/openbios-ppc",
                 "usr/share/qemu/slof.bin",
                 "usr/share/qemu/edk2-aarch64-code.fd",
                 "usr/share/qemu/edk2-arm-vars.fd",
                 "usr/share/qemu/edk2-riscv-code.fd",
                 "usr/share/qemu/edk2-riscv-vars.fd"):
        if not (ROOTFS / tool).exists():
            raise SystemExit(f"required tool missing after extract: {tool}")
    prune_rootfs()
    # MAME DT_NEEDED libs must survive pruning (v0.11.0).
    for lib in ("usr/bin/mame", "usr/lib/libSDL2-2.0.so.0",
                "usr/lib/libSDL2_ttf-2.0.so.0", "usr/lib/libGL.so.1",
                "usr/lib/libX11.so.6", "usr/lib/libXi.so.6",
                "usr/lib/libdrm.so.2", "usr/lib/libfontconfig.so.1",
                "usr/lib/libjpeg.so.8", "usr/lib/libFLAC.so.14",
                "usr/lib/libsqlite3.so.0", "usr/lib/libportaudio.so.2",
                "usr/lib/libportmidi.so.2", "usr/lib/libpulse.so.0",
                "usr/lib/libasound.so.2"):
        if not (ROOTFS / lib).exists():
            raise SystemExit(f"MAME runtime missing after prune: {lib}")
    # Firmware the guest presets reference must survive pruning
    # (v0.9.0: edk2-riscv was pruned in v0.8.0, leaving riscv64
    # with OpenSBI only and no bootable payload).
    for required in ("usr/share/qemu/edk2-riscv-code.fd",
                     "usr/share/qemu/edk2-riscv-vars.fd",
                     "usr/share/qemu/edk2-aarch64-code.fd",
                     "usr/share/qemu/edk2-arm-code.fd",
                     "usr/share/qemu/edk2-arm-vars.fd",
                     "usr/share/qemu/edk2-loongarch64-code.fd",
                     "usr/share/qemu/edk2-loongarch64-vars.fd",
                     # i386 UEFI32 + hppa SeaBIOS + riscv32 OpenSBI
                     # must survive pruning too.
                     "usr/share/qemu/edk2-i386-code.fd",
                     "usr/share/qemu/edk2-i386-vars.fd",
                     "usr/share/qemu/hppa-firmware.img",
                     "usr/share/qemu/hppa-firmware64.img",
                     "usr/share/qemu/opensbi-riscv32-generic-fw_dynamic.bin",
                     "usr/share/qemu/opensbi-riscv64-generic-fw_dynamic.bin"):
        if not (ROOTFS / required).exists():
            raise SystemExit(f"required guest firmware missing after prune: {required}")
    # No shell in YadoOS: drop anything a package dragged in.
    for shell in ("bin/sh", "bin/ash", "bin/busybox"):
        p = ROOTFS / shell
        if p.exists() or p.is_symlink():
            p.unlink()

    print("[3/6] kernel image + driver modules (generic PC hardware)")
    kver, module_names = extract_kernel(download_package(kernel_pkg))
    if "r8152" not in module_names:
        raise SystemExit("r8152 module missing (UGREEN CM648 / RTL8156BG)")
    for required in ("igb", "igc", "ixgbe", "i40e", "ice", "r8169",
                     "tg3", "bnx2", "bnx2x", "bnxt_en", "mlx4_en",
                     "mlx5_core", "atlantic", "cxgb4", "qlcnic", "qede",
                     "ena", "vfio_pci"):
        if required not in module_names:
            raise SystemExit(f"required NIC/VFIO module missing: {required}")
    print(f"  modules: {len(module_names)} bundled")
    bootloader = extract_bootloader(bootloader_pkg)

    print("[4/6] assembling rootfs (our init + config)")
    binary = build_rust_binary()
    shutil.copy2(binary, ROOTFS / "init")
    os.chmod(ROOTFS / "init", 0o755)
    (ROOTFS / "etc").mkdir(exist_ok=True)
    (ROOTFS / "etc/hostname").write_text("yadoos\n")
    (ROOTFS / "etc/hosts").write_text("127.0.0.1 localhost yadoos\n::1 localhost\n")
    (ROOTFS / "etc/resolv.conf").write_text("")  # filled in by DHCP at boot
    (ROOTFS / "etc/passwd").write_text(
        "root:x:0:0:root:/root:/bin/false\n"
        "nobody:x:65534:65534:nobody:/:/bin/false\n"
    )
    (ROOTFS / "etc/group").write_text(
        "root:x:0:\nkvm:x:78:\nnogroup:x:65534:\n"
    )
    for d in ("proc", "sys", "dev", "tmp", "run", "data", "root",
              "mnt", "dev/shm", "dev/pts", "dev/net"):
        (ROOTFS / d).mkdir(parents=True, exist_ok=True)
    for dirpath, dirnames, filenames in os.walk(ROOTFS):
        os.chmod(dirpath, 0o755)
        for name in filenames:
            full = Path(dirpath) / name
            if full.is_symlink():
                continue
            mode = full.stat().st_mode & 0o777
            os.chmod(full, mode | 0o444 | (0o111 if mode & 0o100 else 0))
    os.chmod(ROOTFS / "tmp", 0o1777)
    os.chmod(ROOTFS / "data", 0o755)

    print("[5/6] packing initramfs")
    initramfs = BUILD / "initramfs.cpio.gz"
    write_cpio_gz(ROOTFS, initramfs)
    kernel = BUILD / "vmlinuz"
    print(f"  kernel:    {kernel} ({kernel.stat().st_size:,} bytes) sha256={sha256(kernel)[:16]}...")
    print(f"  initramfs: {initramfs} ({initramfs.stat().st_size:,} bytes) sha256={sha256(initramfs)[:16]}...")
    print(f"  init bin:  {binary.stat().st_size:,} bytes (static musl, x86-64 baseline)")
    print(f"  drivers:   {len(module_names)} modules for kernel {kver}")

    image = None
    if "--no-image" not in sys.argv:
        print("[6/6] building bootable disk image (GPT: ESP + data)")
        image = build_disk_image(kernel, initramfs, bootloader)
        print(f"  image:     {image} ({image.stat().st_size:,} bytes)")

    iso = None
    if "--no-iso" not in sys.argv:
        print("[iso] building hybrid ISO (UEFI + BIOS live/installer)")
        iso = build_iso(kernel, initramfs, bootloader, packages)

    if "--zip" in sys.argv:
        if image is None:
            raise SystemExit("--zip needs the disk image; drop --no-image")
        if iso is not None:
            iso_copy = ROOT.parent / iso.name
            shutil.copy2(iso, iso_copy)
            print(f"  iso copy:  {iso_copy} ({iso_copy.stat().st_size:,} bytes) "
                  f"sha256={sha256(iso_copy)}")
        image_copy = ROOT.parent / image.name
        if shutil.which("cp"):
            subprocess.run(["cp", "--sparse=always", str(image), str(image_copy)],
                           check=True)
        else:
            shutil.copy2(image, image_copy)
        gz_path = ROOT.parent / (image.name + ".gz")
        with open(image, "rb") as src, gzip.open(gz_path, "wb", compresslevel=9) as dst:
            shutil.copyfileobj(src, dst, length=1024 * 1024)
        # A/B update package: stored (uncompressed) zip entries only,
        # manifest with SHA-256 of both payloads. Applied via the
        # Web GUI update page to the inactive slot.
        update_path = ROOT.parent / f"yadoos-v{VERSION}-update.zip"
        manifest = (
            f"version={VERSION}\n"
            f"vmlinuz_sha256={sha256(kernel)}\n"
            f"initramfs_sha256={sha256(initramfs)}\n"
        )
        with zipfile.ZipFile(update_path, "w", zipfile.ZIP_STORED) as z:
            z.writestr("manifest.txt", manifest)
            z.write(kernel, "vmlinuz")
            z.write(initramfs, "initramfs.cpio.gz")
        print(f"  update pkg:{update_path} ({update_path.stat().st_size:,} bytes)")
        zip_path = ROOT.parent / f"yadoos-v{VERSION}-qemu-windows.zip"
        folder = f"yadoos-v{VERSION}"
        ovmf = find_ovmf()
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            z.write(image, f"{folder}/{image.name}")
            # Stamp the current version into the starter files so the .bat
            # always looks for the image shipped beside it (a stale version
            # string here once made the starter report its own .img missing).
            def stamp(data: bytes) -> bytes:
                data = re.sub(rb"yadoos-v\d+\.\d+\.\d+", f"yadoos-v{VERSION}".encode(), data)
                data = re.sub(rb"YadoOS v\d+\.\d+\.\d+", f"YadoOS v{VERSION}".encode(), data)
                return data

            bat = stamp((ROOT / "packaging/run-qemu-windows.bat").read_bytes())
            bat = bat.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
            z.writestr(f"{folder}/run-qemu-windows.bat", bat)
            readme = stamp((ROOT / "packaging/README-windows.txt").read_bytes())
            z.writestr(f"{folder}/README-windows.txt", readme)
            z.write(update_path, f"{folder}/{update_path.name}")
            if ovmf is not None:
                z.write(ovmf[0], f"{folder}/OVMF_CODE.fd")
                z.write(ovmf[1], f"{folder}/OVMF_VARS_TEMPLATE.fd")
        # Regression check (v0.3.0 starter shipped a bat pointing at
        # the previous version's .img): the bat inside the zip must
        # name exactly the .img bundled beside it.
        with zipfile.ZipFile(zip_path) as z:
            names = z.namelist()
            bat_text = z.read(f"{folder}/run-qemu-windows.bat").decode("utf-8", "replace")
            m = re.search(r'set "IMG=([^"]+)"', bat_text)
            assert m, "starter bat has no IMG= line"
            assert f"{folder}/{m.group(1)}" in names, (
                f"starter bat IMG={m.group(1)} but zip contains {names}"
            )
            assert m.group(1) == image.name, (m.group(1), image.name)
        print(f"  starter zip check: bat IMG={image.name} matches bundled image")
        print(f"  image copy:{image_copy} ({image_copy.stat().st_size:,} bytes)")
        print(f"  image gz:  {gz_path} ({gz_path.stat().st_size:,} bytes)")
        print(f"  zip:       {zip_path} ({zip_path.stat().st_size:,} bytes)"
              + ("" if ovmf else "  [WARNING: no OVMF found to bundle]"))


if __name__ == "__main__":
    main()
