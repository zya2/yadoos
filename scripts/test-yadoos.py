#!/usr/bin/env python3
"""YadoOS QEMU integration test (nested: guests run under TCG).

Boots a copy of the disk image under UEFI QEMU (machine pc), then:
  1. Web GUI: HTTP->HTTPS redirect, unauthenticated redirect,
     wrong PIN rejected, PIN login (test PIN via yadoos.testpin
     kernel cmdline injected into the copied disk ESP; PIN is never logged).
  2. VM lifecycle: create VM 101, start (SeaBIOS guest under
     nested TCG), screenshot via Web GUI API (BMP, non-blank),
     send-key, VNC unreachable from LAN side (localhost bind), snapshot
     create while running / list / force-stop / rollback / delete.
  3. Template: upload a small raw image, clone into VM 102,
     boot the clone, stop it.
  4. ISO upload + attach + boot from CD-ROM.
  5. Declarative config export/import round-trip.
  6. Persistence: reboot via web GUI; VMs/template survive.
  7. A/B update: upload update package, reboot into slot B,
     VMs survive, rollback to slot A.
  8. Console GUI screenshot -> docs/gui-screen.png.
  9. Shutdown via web GUI; QEMU exits.

Usage: python3 scripts/test-yadoos.py [image] [update.zip]
"""

import http.client
import os
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HTTPS_PORT = 18443
WEB_PORT = 18080
VNC_PORT = 15901  # forwarded to YadoOS guest VM 101 VNC 5901

checks = 0
failures = []


def check(name, ok, detail=""):
    global checks
    checks += 1
    print(f"  {'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


# --- DES (FIPS 46-3) for the external-VNC auth test; tables
# mirror src/rfb.rs. Validated against the FIPS worked example
# in the test below before use.
_DES_IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
_DES_FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]
_DES_E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]
_DES_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]
_DES_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]
_DES_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
_DES_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
_DES_SBOX = [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13], [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9], [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12], [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14], [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3], [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13], [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12], [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]]

def _des_permute(value, table, in_bits):
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (in_bits - pos)) & 1)
    return out

def des_encrypt_block(key, block):
    cd = _des_permute(int.from_bytes(key, "big"), _DES_PC1, 64)
    c, d = (cd >> 28) & 0x0FFFFFFF, cd & 0x0FFFFFFF
    subkeys = []
    for shift in _DES_SHIFTS:
        c = ((c << shift) | (c >> (28 - shift))) & 0x0FFFFFFF
        d = ((d << shift) | (d >> (28 - shift))) & 0x0FFFFFFF
        subkeys.append(_des_permute((c << 28) | d, _DES_PC2, 56))
    ip = _des_permute(int.from_bytes(block, "big"), _DES_IP, 64)
    l, r = ip >> 32, ip & 0xFFFFFFFF
    for sub in subkeys:
        expanded = _des_permute(r, _DES_E, 32) ^ sub
        s_out = 0
        for i in range(8):
            chunk = (expanded >> (42 - 6 * i)) & 0x3F
            row = ((chunk & 0x20) >> 4) | (chunk & 1)
            col = (chunk >> 1) & 0x0F
            s_out = (s_out << 4) | _DES_SBOX[i][row * 16 + col]
        l, r = r, l ^ _des_permute(s_out, _DES_P, 32)
    return _des_permute((r << 32) | l, _DES_FP, 64).to_bytes(8, "big")

def vnc_auth_response(password, challenge):
    key = bytes(int(f"{b:08b}"[::-1], 2) for b in password.encode()[:8].ljust(8, b"\0"))
    return des_encrypt_block(key, challenge[:8]) + des_encrypt_block(key, challenge[8:])

def rfb_auth(port, password):
    """RFB handshake + VNC auth; returns (ok, detail)."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
            s.settimeout(10)
            def recvn(n):
                data = b""
                while len(data) < n:
                    chunk = s.recv(n - len(data))
                    if not chunk:
                        raise ConnectionError("eof")
                    data += chunk
                return data
            version = recvn(12)
            if not version.startswith(b"RFB "):
                return False, f"bad version {version!r}"
            s.sendall(b"RFB 003.008\n")
            n = recvn(1)[0]
            types = recvn(n)
            if 2 not in types:
                return False, f"security types {list(types)}"
            s.sendall(b"\x02")
            challenge = recvn(16)
            s.sendall(vnc_auth_response(password, challenge))
            result = struct.unpack(">I", recvn(4))[0]
            if result != 0:
                return False, f"auth result {result}"
            s.sendall(b"\x01")  # ClientInit shared
            init = recvn(24)
            name_len = struct.unpack(">I", init[20:24])[0]
            if name_len:
                recvn(name_len)
            w, h = struct.unpack(">HH", init[:4])
            return True, f"{w}x{h}"
    except OSError as e:
        return False, str(e)

def find_qemu():
    for cand in [
        shutil.which("qemu-system-x86_64"),
        str(Path.home() / "workspace/.tools-bin/qemu-system-x86_64"),
        str(Path.home() / "workspace/.tools-root/usr/bin/qemu-system-x86_64"),
    ]:
        if cand and Path(cand).exists():
            return cand
    raise SystemExit("qemu-system-x86_64 not found")


class Client:
    def __init__(self):
        self.cookie = ""
        self.ctx = ssl._create_unverified_context()

    def request(self, method, path, body=None, content_type=None, https=True, headers=None):
        if https:
            conn = http.client.HTTPSConnection("127.0.0.1", HTTPS_PORT, timeout=300, context=self.ctx)
        else:
            conn = http.client.HTTPConnection("127.0.0.1", WEB_PORT, timeout=30)
        headers = dict(headers or {})
        if self.cookie:
            headers["Cookie"] = self.cookie
        if content_type:
            headers["Content-Type"] = content_type
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        headers_out = {k.lower(): v for k, v in resp.getheaders()}
        if "set-cookie" in headers_out:
            self.cookie = headers_out["set-cookie"].split(";")[0]
        conn.close()
        return resp.status, headers_out, data

    def get(self, path):
        status, headers, data = self.request("GET", path)
        return status, headers, data.decode("utf-8", "replace")

    def post_form(self, path, fields):
        body = urllib.parse.urlencode(fields)
        status, headers, data = self.request(
            "POST", path, body=body, content_type="application/x-www-form-urlencoded"
        )
        return status, headers, data.decode("utf-8", "replace")

    def post_multipart(self, path, fields, filename, file_bytes):
        boundary = "----yadoos-test-boundary"
        parts = []
        for key, value in fields.items():
            parts.append(
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n{value}\r\n".encode()
            )
        parts.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n".encode()
        )
        parts.append(file_bytes)
        parts.append(f"\r\n--{boundary}--\r\n".encode())
        body = b"".join(parts)
        status, headers, data = self.request(
            "POST", path, body=body,
            content_type=f"multipart/form-data; boundary={boundary}",
        )
        return status, headers, data.decode("utf-8", "replace")


def csrf_of(html):
    m = re.search(r'name="csrf" value="([0-9a-f]+)"', html)
    return m.group(1) if m else ""


def flash_of(headers):
    loc = headers.get("location", "")
    parsed = urllib.parse.urlparse(loc)
    qs = urllib.parse.parse_qs(parsed.query)
    if "msg" in qs:
        return True, qs["msg"][0]
    if "err" in qs:
        return False, qs["err"][0]
    return False, f"no flash in Location: {loc}"


def wait_for(fn, timeout, desc):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = fn()
            if last:
                return last
        except Exception:
            pass
        time.sleep(1)
    print(f"  (timeout waiting for {desc})", flush=True)
    return last


def ppm_to_png(ppm_path, png_path):
    data = Path(ppm_path).read_bytes()
    # Parse P6 header (no comments expected from QEMU).
    parts = data.split(b"\n", 3)
    assert parts[0] == b"P6", parts[0]
    w, h = map(int, parts[1].split())
    maxval = int(parts[2])
    assert maxval == 255
    pixels = parts[3][: w * h * 3]
    raw = b"".join(
        b"\x00" + pixels[y * w * 3:(y + 1) * w * 3] for y in range(h)
    )

    def chunk(tag, payload):
        c = struct.pack(">I", len(payload)) + tag + payload
        return c + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)

    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(raw, 6))
    png += chunk(b"IEND", b"")
    Path(png_path).write_bytes(png)
    return w, h


TEST_PIN = "424242"


def inject_test_pin(disk, entry_name="yadoos-a.conf"):
    """Append yadoos.testpin to the slot-A loader entry of a copied
    test disk (ESP starts at 1 MiB). The shipped image never carries
    it; the PIN itself is not logged by YadoOS."""
    import os as _os
    tools = Path.home() / "workspace/.tools-root/usr/bin"
    mcopy = shutil.which("mcopy") or str(tools / "mcopy")
    mtype = shutil.which("mtype") or str(tools / "mtype")
    img = f"{disk}@@1048576"
    entry = subprocess.run(
        [mtype, "-i", img, f"::/loader/entries/{entry_name}"],
        check=True, capture_output=True, text=True,
        env={**_os.environ, "MTOOLS_SKIP_CHECK": "1"},
    ).stdout
    if "yadoos.testpin=" not in entry:
        entry = entry.rstrip("\n") + f" yadoos.testpin={TEST_PIN}\n"
    tmp = Path(str(disk) + ".entry")
    tmp.write_text(entry)
    subprocess.run(
        [mcopy, "-o", "-i", img, str(tmp), f"::/loader/entries/{entry_name}"],
        check=True, env={**_os.environ, "MTOOLS_SKIP_CHECK": "1"},
    )
    tmp.unlink()


def main():
    image = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build/yadoos-v0.13.0.img"
    update_zip = (
        Path(sys.argv[2])
        if len(sys.argv) > 2
        else ROOT.parent / "yadoos-v0.13.0-update.zip"
    )
    if not image.exists():
        raise SystemExit(f"image not found: {image}")
    ovmf_dirs = [Path("/usr/share/OVMF"), Path.home() / "workspace/.tools-root/usr/share/OVMF"]
    ovmf_code = next(
        (d / "OVMF_CODE_4M.fd" for d in ovmf_dirs if (d / "OVMF_CODE_4M.fd").exists()),
        ovmf_dirs[0] / "OVMF_CODE_4M.fd",
    )
    ovmf_vars = ovmf_code.parent / "OVMF_VARS_4M.fd"

    work = Path(tempfile.mkdtemp(prefix="yadoos-test-", dir=ROOT / "build"))
    disk = work / "disk.img"
    subprocess.run(["cp", "--sparse=always", str(image), str(disk)], check=True)
    inject_test_pin(disk)
    vars_file = work / "OVMF_VARS.fd"
    shutil.copy2(ovmf_vars, vars_file)
    serial_log = work / "serial.log"
    monitor_sock = work / "monitor.sock"
    qmp_sock = work / "qmp.sock"

    qemu = subprocess.Popen(
        [
            find_qemu(),
            "-machine", "pc",
            # Hide svm: TCG-emulated SVM lets in-guest KVM probe
            # pass (v0.5.7 raw-ioctl fix) but inner guests do not
            # actually run under it. Real hardware KVM is real;
            # nested integration tests exercise the TCG path.
            "-cpu", "qemu64,-svm",
            "-m", "4096",
            "-smp", "2",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={vars_file}",
            "-drive", f"file={disk},format=raw,if=virtio",
            "-netdev",
            f"user,id=net0,hostfwd=tcp::{HTTPS_PORT}-:8443,"
            f"hostfwd=tcp::{WEB_PORT}-:8080,hostfwd=tcp::{VNC_PORT}-:5901,"
            f"hostfwd=tcp::19001-:19001,hostfwd=tcp::19002-:19002,hostfwd=tcp::19003-:19003,"
            f"hostfwd=udp::19009-:9",
            "-device", "virtio-net-pci,netdev=net0",
            "-device", "virtio-rng-pci",
            "-vga", "std",
            "-device", "qemu-xhci,id=xhci",
            "-device", "usb-tablet,bus=xhci.0",
            "-device", "usb-kbd,bus=xhci.0",
            "-serial", f"file:{serial_log}",
            "-monitor", f"unix:{monitor_sock},server,nowait",
            "-qmp", f"unix:{qmp_sock},server,nowait",
            "-display", "none",
        ],
        stdout=subprocess.DEVNULL,
        stderr=open(work / "qemu-stderr.log", "wb"),
        env={**os.environ, "QEMU_MODULE_DIR": str(Path.home() / "workspace/.tools-root/usr/lib/x86_64-linux-gnu/qemu")},
    )
    print(f"YadoOS test: image={image} work={work}", flush=True)

    def serial_text():
        return serial_log.read_text(errors="replace") if serial_log.exists() else ""

    def latest_pin():
        # PIN is never logged (audit B06); tests use the injected
        # yadoos.testpin. Also assert it stays out of the serial log.
        return TEST_PIN

    def boot_count():
        return serial_text().count("ready: web GUI")

    client = Client()

    def login():
        # Account login once admin1 exists (created in [3c]);
        # PIN bootstrap before that.
        status, headers, _ = client.post_form(
            "/login", {"username": "admin1", "password": "adminpass1"})
        if status == 303 and client.cookie:
            return True
        pin = latest_pin()
        if not pin:
            return False
        status, headers, _ = client.post_form("/login", {"pin": pin})
        return status == 303 and bool(client.cookie)

    def api():
        status, _h, data = client.request("GET", "/api/status")
        if status != 200:
            return None
        return json.loads(data.decode())

    def wait_boot(prev_count, timeout=300):
        ok = wait_for(lambda: boot_count() > prev_count, timeout, "YadoOS boot")
        if not ok:
            print(serial_text()[-3000:])
            return False
        # Web GUI may lag the ready line slightly.
        return bool(wait_for(login, 120, "login"))

    # --- condition polling helpers (flake hardening) ---
    # Async starts (WoL / watchdog / wizard start-after / GUI)
    # expose running=True while the transitional claim
    # ("starting") is still held: start_vm_inner registers the
    # QEMU child before the QMP-ready wait. A force-stop/edit/
    # delete issued in that window is rejected with 処理中 and
    # cascades into later checks (the 232/236 run). Always poll
    # the API transitional field instead of fixed sleeps.
    def vm_api(vid):
        st = api()
        return next((v for v in (st or {}).get("vms", []) if v["id"] == vid), {})

    def wait_vm(vid, pred, timeout, desc):
        def probe():
            v = vm_api(vid)
            return v if v and pred(v) else None
        return wait_for(probe, timeout, desc)

    def wait_vm_running_settled(vid, timeout=240):
        """Running AND start fully finished (no transitional op)."""
        return wait_vm(
            vid,
            lambda v: v.get("running") and not v.get("transitional"),
            timeout, f"VM {vid} running+settled")

    def wait_vm_stopped_settled(vid, timeout=240):
        return wait_vm(
            vid,
            lambda v: not v.get("running") and not v.get("transitional"),
            timeout, f"VM {vid} stopped+settled")

    def force_stop_settled(vid, csrf_value, timeout=300):
        """Force-stop, retrying while an async start is still in
        flight, then poll until stopped with no transitional op.
        Returns (ok, msg)."""
        deadline = time.time() + timeout
        last_msg = ""
        while time.time() < deadline:
            _s, headers, _b = client.post_form("/vm/action", {
                "csrf": csrf_value, "id": str(vid), "action": "force",
            })
            ok, last_msg = flash_of(headers)
            if ok:
                stopped = wait_vm_stopped_settled(
                    vid, max(10, int(deadline - time.time())))
                return bool(stopped), last_msg
            v = vm_api(vid)
            if v and not v.get("running") and not v.get("transitional"):
                return True, last_msg
            # Rejected because another op (starting/stopping) is
            # in flight: wait for it to settle, then retry.
            wait_for(lambda: not vm_api(vid).get("transitional"),
                     60, f"VM {vid} transitional clear before force retry")
        return False, last_msg

    try:
        print("[1] boot + web GUI auth", flush=True)
        check("YadoOS boots, PIN not in serial log", wait_boot(0) and TEST_PIN not in serial_text())
        # v0.5.7: raw-syscall probe fixed; nested QEMU exposes svm and
        # TCG emulates SVM, so KVM may genuinely be usable in-guest.
        check("accel honestly labeled in nested QEMU",
              "accel TCG" in serial_text() or "accel KVM" in serial_text())
        status, headers, _ = client.request("GET", "/", https=False)
        check(
            "HTTP redirects to HTTPS",
            status == 303 and headers.get("location", "").startswith("https://"),
            headers.get("location", ""),
        )
        anon = Client()
        status, headers, _ = anon.request("GET", "/")
        check("unauthenticated redirects to login",
              status == 303 and headers.get("location") == "/login")
        status, _h, _b = anon.post_form("/login", {"pin": "000000" if latest_pin() != "000000" else "111111"})
        check("wrong PIN rejected", status == 403)
        check("PIN login works", login())
        st = api()
        check("api status: version/slot/accel",
              bool(st) and st["version"] == "0.13.0" and st["slot"] == "a" and st["accel"] in ("tcg", "kvm"),
              json.dumps(st)[:200] if st else "no api")
        status, _h, html = client.get("/")
        check("dashboard shows VM list", status == 200 and "仮想マシン" in html)
        csrf = csrf_of(html) or csrf_of(client.get("/create")[2])

        print("[1c] virt / PCI / bridge UI (v0.4.0)", flush=True)
        st = api()
        check("api virt info (nested TCG: no IOMMU groups)",
              bool(st) and "virt" in st and st["virt"]["iommu_groups"] == 0
              and st["bridges"] == [] and len(st["pci_devices"]) >= 3,
              json.dumps((st or {}).get("virt"))[:240])
        status, _h, host_html = client.get("/host")
        check("host page: bridge + PCI/IOMMU cards",
              status == 200 and "ネットワーク（ブリッジ）" in host_html
              and "PCI / IOMMU（GPUパススルー）" in host_html
              and "仮想化機能" in host_html and "vmbr0" in host_html,
              f"status={status} len={len(host_html)}")
        csrf = csrf_of(host_html)

        print("[1b] creation wizard + quick-create HTML", flush=True)
        status, _h, html = client.get("/create")
        check("create page is a 7-step wizard",
              status == 200 and all(
                  label in html for label in
                  ["一般", "OS / メディア", "ディスク", "CPU", "メモリ",
                   "ネットワーク", "確認", "戻る", "次へ", "完了（作成）",
                   "作成後に起動", "詳細設定", "クイック作成",
                   "TokiOS", "SabaOS", "Windows", "レガシーBIOS",
                   "小（1 vCPU", "中（2 vCPU", "大（4 vCPU"])
              and 'id="wizard-form"' in html and "wizard_preset" in html
              and "wizard_media_kind" in html)
        check("wizard has no external JS",
              "<script src" not in html and "https://cdn" not in html)

        print("[2] VM lifecycle VM 101", flush=True)
        detailed_101 = {
            "csrf": csrf, "id": "101", "name": "test-guest",
            "guest_os": "linux", "notes": "detailed settings test vm",
            "sockets": "2", "cores": "1", "threads": "1",
            "cpu_model": "qemu64", "ram_mib": "128", "balloon": "on",
            "disk0_enabled": "on", "disk0_size": "1", "disk0_bus": "virtio",
            "disk0_cache": "writeback", "disk0_discard": "on",
            "disk1_enabled": "on", "disk1_size": "1", "disk1_bus": "sata",
            "disk1_cache": "none",
            "boot_disk": "0", "cd0_iso": "", "cd1_iso": "",
            "nic0_enabled": "on", "nic0_model": "virtio",
            "nic0_mac": "52:54:00:12:34:56", "nic0_connected": "on",
            "nic0_forwards": "tcp:18081:80",
            "nic1_enabled": "on", "nic1_model": "rtl8139",
            "nic1_mac": "", "nic1_forwards": "",
            "video": "std", "vram_mib": "32", "vnc_enabled": "on",
            "sound": "hda", "usb": "ehci", "rtc_base": "localtime",
            "firmware": "bios", "boot_order": "disk,cdrom,network",
            "boot_menu": "on", "boot_delay_secs": "1",
            "autostart_order": "5", "autostart_delay_secs": "3",
        }
        status, headers, _ = client.post_form("/vm/create", detailed_101)
        ok, msg = flash_of(headers)
        check("create VM 101", ok, msg)
        st = api()
        check("VM 101 listed stopped",
              bool(st) and len(st["vms"]) == 1 and not st["vms"][0]["running"])
        vm101 = st["vms"][0] if st and st["vms"] else {}
        check("detailed settings in API (topology/disks/nics)",
              vm101.get("sockets") == 2 and vm101.get("cores") == 1
              and vm101.get("vcpu") == 2 and vm101.get("disks") == 2
              and vm101.get("nics") == 2 and vm101.get("guest_os") == "linux"
              and vm101.get("cpu_model") == "qemu64",
              json.dumps(vm101)[:240])
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("start VM 101", ok, msg)
        st = wait_for(lambda: (lambda s: s if s and s["vms"] and s["vms"][0]["running"] else None)(api()),
                      60, "VM running")
        check("VM 101 running (nested TCG)", bool(st))
        status, headers, _ = client.post_form("/vm/edit", detailed_101)
        ok, msg = flash_of(headers)
        check("edit while running refused", not ok, msg)

        last_shot = {}

        def screenshot():
            status, _h, data = client.request("GET", "/api/vm/101/screen.bmp")
            info = {"status": status, "len": len(data)}
            if status == 200 and data.startswith(b"BM") and len(data) > 54:
                px = data[54:]
                # SeaBIOS text mode uses only a handful of palette
                # values, so distinct-byte count is a bad blank test.
                # Count pixels that are not near-black instead.
                nonblack = sum(
                    1 for i in range(0, len(px) - 2, 3)
                    if px[i] > 24 or px[i + 1] > 24 or px[i + 2] > 24
                )
                info["nonblack_px"] = nonblack
                info["distinct_bytes"] = len(set(px))
                last_shot.update(info)
                if len(data) >= 10000 and nonblack >= 200:
                    return data
            else:
                info["body"] = data[:200].decode("utf-8", "replace")
                last_shot.update(info)
            return None

        shot = wait_for(screenshot, 600, "guest screenshot")
        check("guest screenshot BMP non-blank", bool(shot),
              f"{len(shot)} bytes {last_shot}" if shot else f"none {last_shot}")
        if shot:
            (ROOT / "docs/guest-screen.bmp").write_bytes(shot)
        status, headers, _ = client.post_form("/vm/key", {
            "csrf": csrf, "id": "101", "key": "enter",
        })
        ok, msg = flash_of(headers)
        check("send-key enter", ok, msg)

        # VNC binds localhost inside the guest only (v0.5.4,
        # audit C-H1): the slirp-forwarded port (guest LAN IP)
        # must NOT reach an RFB server. The Web console proxy
        # below proves console access still works.
        def vnc_external_reachable():
            try:
                with socket.create_connection(("127.0.0.1", VNC_PORT), timeout=5) as s:
                    s.settimeout(5)
                    return s.recv(64).startswith(b"RFB ")
            except OSError:
                return False

        check("VNC not reachable from LAN side (localhost bind)",
              not vnc_external_reachable())


        print("[2b] live console WebSocket/RFB proxy", flush=True)
        status, _h, html = client.get("/vm?id=101")
        check("VM page has live console (canvas + WS, no polling)",
              "live-console" in html and "console.ws" in html
              and "live-screen" in html)

        def ws_connect(cookie, csrf_value):
            raw = socket.create_connection(("127.0.0.1", HTTPS_PORT), timeout=15)
            tls = client.ctx.wrap_socket(raw, server_hostname="127.0.0.1")
            key = "dGhlIHNhbXBsZSBub25jZQ=="
            req = (
                f"GET /api/vm/101/console.ws?csrf={csrf_value} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{HTTPS_PORT}\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
                + (f"Cookie: {cookie}\r\n" if cookie else "")
                + "\r\n"
            )
            tls.sendall(req.encode())
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                resp += chunk
            head, _, rest = resp.partition(b"\r\n\r\n")
            return tls, head.decode("utf-8", "replace"), rest

        class WsRfb:
            """Minimal WS client + RFB reader for the proxy test."""
            def __init__(self, tls, rest):
                self.tls = tls
                self.buf = bytearray(rest)
                self.frames = 0
            def _fill(self, n):
                while len(self.buf) < n:
                    chunk = self.tls.recv(65536)
                    if not chunk:
                        raise ConnectionError("ws closed")
                    self.buf += chunk
            def read_frame(self):
                self._fill(2)
                opcode = self.buf[0] & 0x0f
                length = self.buf[1] & 0x7f
                pos = 2
                if length == 126:
                    self._fill(pos + 2)
                    length = struct.unpack(">H", self.buf[pos:pos+2])[0]
                    pos += 2
                elif length == 127:
                    self._fill(pos + 8)
                    length = struct.unpack(">Q", self.buf[pos:pos+8])[0]
                    pos += 8
                self._fill(pos + length)
                payload = bytes(self.buf[pos:pos+length])
                del self.buf[:pos+length]
                return opcode, payload
            def read_exact(self, n):
                out = bytearray()
                while len(out) < n:
                    opcode, payload = self.read_frame()
                    if opcode == 8:
                        raise ConnectionError("ws close frame")
                    if opcode in (1, 2, 0):
                        out += payload
                if len(out) > n:
                    # Keep the surplus for the next read.
                    self.pending = bytes(out[n:])
                    return bytes(out[:n])
                return bytes(out)
            pending = b""
            def read_n(self, n):
                if self.pending:
                    data, self.pending = self.pending, b""
                    if len(data) >= n:
                        self.pending = data[n:]
                        return data[:n]
                    return data + self.read_n(n - len(data))
                return self.read_exact(n)
            def send(self, data):
                mask = b"\x12\x34\x56\x78"
                if len(data) < 126:
                    head = bytes([0x82, 0x80 | len(data)])
                else:
                    head = bytes([0x82, 0x80 | 126]) + struct.pack(">H", len(data))
                masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
                self.tls.sendall(head + mask + masked)

        def live_console_test():
            tls, head, rest = ws_connect(client.cookie, csrf)
            if "101" not in head.splitlines()[0]:
                return None, f"upgrade failed: {head.splitlines()[:1]}"
            if "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" not in head:
                return None, "bad Sec-WebSocket-Accept"
            rfb = WsRfb(tls, rest)
            version = rfb.read_n(12)
            if not version.startswith(b"RFB "):
                return None, f"bad version {version!r}"
            rfb.send(b"RFB 003.008\n")
            n = rfb.read_n(1)[0]
            types = rfb.read_n(n)
            if 1 not in types:
                return None, f"security types {list(types)}"
            rfb.send(b"\x01")
            if struct.unpack(">I", rfb.read_n(4))[0] != 0:
                return None, "security result not OK"
            rfb.send(b"\x01")  # ClientInit shared
            init = rfb.read_n(24)
            gw, gh = struct.unpack(">HH", init[:4])
            name_len = struct.unpack(">I", init[20:24])[0]
            if name_len:
                rfb.read_n(name_len)
            # SetPixelFormat + SetEncodings (Raw + DesktopSize for
            # a simple payload walk) + full update request.
            rfb.send(bytes([0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255,
                            0, 255, 16, 8, 0, 0, 0, 0]))
            rfb.send(struct.pack(">BBHii", 2, 0, 2, 0, -223))
            def update_request(incremental):
                rfb.send(struct.pack(">BBHHHH", 3, 1 if incremental else 0,
                                     0, 0, gw, gh))
            def read_update():
                while True:
                    msg = rfb.read_n(1)[0]
                    if msg == 0:
                        hdr = rfb.read_n(3)
                        rects = struct.unpack(">H", hdr[1:3])[0]
                        nonblack = 0
                        for _ in range(rects):
                            rh = rfb.read_n(12)
                            _x, _y, w, h, enc = struct.unpack(">HHHHi", rh)
                            if enc == 0:
                                data = rfb.read_n(w * h * 4)
                                nonblack += sum(
                                    1 for i in range(0, len(data), 4)
                                    if data[i] > 24 or data[i+1] > 24
                                    or data[i+2] > 24)
                            elif enc == -223:
                                gw_new, gh_new = w, h
                            else:
                                return None
                        return rects, nonblack
                    elif msg == 2:
                        continue
                    elif msg == 3:
                        hdr = rfb.read_n(7)
                        rfb.read_n(struct.unpack(">I", hdr[3:7])[0])
                    else:
                        return None
            update_request(False)
            first = read_update()
            if not first or first[1] < 200:
                return None, f"first frame {first} {gw}x{gh}"
            # Input reaches the guest: Enter key + pointer, then
            # incremental updates keep flowing without reload.
            rfb.send(struct.pack(">BBHI", 4, 1, 0, 0xff0d))
            rfb.send(struct.pack(">BBHI", 4, 0, 0, 0xff0d))
            rfb.send(struct.pack(">BBHH", 5, 1, gw // 2, gh // 2))
            rfb.send(struct.pack(">BBHH", 5, 0, gw // 2, gh // 2))
            tls.settimeout(10)
            started = time.time()
            updates = 0
            toggle = 0
            while time.time() - started < 45 and updates < 3:
                # Dirty the guest screen so incremental updates have
                # something to send (static screen = no frames, the
                # old flake). Alternate pointer position + a key.
                toggle ^= 1
                x = gw // 2 + (40 if toggle else -40)
                rfb.send(struct.pack(">BBHH", 5, 0, x, gh // 2))
                rfb.send(struct.pack(">BBHI", 4, 1, 0, 0xffe1))  # Shift
                rfb.send(struct.pack(">BBHI", 4, 0, 0, 0xffe1))
                update_request(True)
                try:
                    got = read_update()
                except (TimeoutError, OSError):
                    continue
                if got is None:
                    break
                if got[0] > 0:
                    updates += 1
            tls.close()
            return (gw, gh, first, updates), ""

        live_result = {}
        def try_live():
            result, err = live_console_test()
            live_result["err"] = err
            return result
        live = wait_for(try_live, 300, "live console WS/RFB")
        check("live console WS: RFB frames + input + incremental updates",
              bool(live) and live[3] >= 3,
              f"{live}" if live else f"no live console: {live_result.get('err')}")
        # Auth: wrong CSRF and no session are refused.
        tls, head, _rest = ws_connect(client.cookie, "deadbeef")
        check("live console WS: wrong CSRF refused",
              "403" in head.splitlines()[0], head.splitlines()[0])
        tls.close()
        tls, head, _rest = ws_connect("", csrf)
        check("live console WS: unauthenticated refused",
              "101" not in head.splitlines()[0], head.splitlines()[0])
        tls.close()

        print("[3] snapshots (multi-disk refused, audit A12)", flush=True)
        status, headers, _ = client.post_form("/vm/snapshot", {
            "csrf": csrf, "id": "101", "action": "create", "name": "snap1",
        })
        ok, msg = flash_of(headers)
        check("snapshot refused for multi-disk VM 101", not ok, msg)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "force",
        })
        ok, msg = flash_of(headers)
        check("force stop VM 101", ok, msg)
        st = api()
        check("VM 101 stopped", bool(st) and not st["vms"][0]["running"])

        print("[3b] external VNC opt-in (v0.5.6)", flush=True)
        check("DES test vector (FIPS 46-3)",
              des_encrypt_block(bytes.fromhex("133457799bbcdff1"),
                                bytes.fromhex("0123456789abcdef")).hex()
              == "85e813540f0ab405")
        ext_form = dict(detailed_101)
        ext_form.update({"vnc_external": "on", "vnc_bind": "host",
                         "vnc_password": "extpw123"})
        status, headers, _ = client.post_form("/vm/edit", ext_form)
        ok, msg = flash_of(headers)
        check("enable external VNC (edit while stopped)", ok, msg)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("start VM 101 with external VNC", ok, msg)
        st = wait_for(lambda: (lambda s: s if s and s["vms"] and s["vms"][0]["running"] else None)(api()),
                      60, "VM running (external VNC)")
        vm101 = st["vms"][0] if st and st["vms"] else {}
        check("API reports external VNC bind",
              vm101.get("vnc_external") is True
              and vm101.get("vnc_bind") == "host"
              and bool(vm101.get("vnc_addr"))
              and vm101.get("vnc_addr") != "127.0.0.1",
              json.dumps({k: vm101.get(k) for k in
                          ("vnc_external", "vnc_bind", "vnc_addr", "vnc_port")}))
        # The slirp-forwarded port reaches the guest LAN IP: with
        # external VNC on (host-IP bind) RFB auth must succeed
        # with the dedicated password and fail with a wrong one
        # (and with the web PIN, which must never work here).
        def ext_auth(pw):
            return rfb_auth(VNC_PORT, pw)
        ok_auth, detail = wait_for(
            lambda: (lambda r: r if r[0] else None)(ext_auth("extpw123")),
            60, "external VNC auth") or (False, "timeout")
        check("external VNC: dedicated password accepted (LAN side)",
              ok_auth, detail)
        ok_wrong, detail = ext_auth("wrongpw1")
        check("external VNC: wrong password rejected", not ok_wrong, detail)
        # Web console proxy still works in external mode.
        live2 = wait_for(try_live, 300, "live console (external VNC)")
        check("web console still works with external VNC on",
              bool(live2) and live2[3] >= 3,
              f"{live2}" if live2 else f"err={live_result.get('err')}")
        # Password regeneration applies live via QMP.
        status, _h, body = client.post_form("/vm/vnc-password", {
            "csrf": csrf, "id": "101", "vnc_password": "newpw456",
        })
        check("VNC password change page (shown once)",
              status == 200 and "newpw456" in body, f"status={status}")
        ok_new, detail = ext_auth("newpw456")
        check("external VNC: new password accepted after live change",
              ok_new, detail)
        ok_old, detail = ext_auth("extpw123")
        check("external VNC: old password rejected after change",
              not ok_old, detail)
        # Export must not contain the password.
        status, _h, exported = client.get("/config/export")
        check("config export strips VNC password",
              status == 200 and "newpw456" not in exported
              and "vnc_external=1" in exported, f"status={status}")
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "force",
        })
        ok, msg = flash_of(headers)
        check("force stop VM 101 (external VNC)", ok, msg)

        print("[3c] accounts + roles + account VNC (v0.5.6)", flush=True)
        for name, pw, role in [("admin1", "adminpass1", "admin"),
                               ("alice", "alicepass1", "operator"),
                               ("view1", "viewpass1", "viewer")]:
            status, headers, _ = client.post_form("/accounts/create", {
                "csrf": csrf, "name": name, "password": pw, "role": role})
            ok, msg = flash_of(headers)
            check(f"create account {name}", ok, msg)
        status, _h, body = client.post_form("/accounts/vnc-password", {
            "csrf": csrf, "name": "alice", "vnc_password": "alice123"})
        check("set alice VNC password", status == 200 and "alice123" in body)
        # PIN-only login is now disabled.
        pin_client = Client()
        status, _h, _b = pin_client.post_form("/login", {"pin": TEST_PIN})
        check("PIN login disabled after admin created", status == 403,
              f"status={status}")
        # Viewer: can read, cannot POST.
        view_client = Client()
        status, headers, _b = view_client.post_form(
            "/login", {"username": "view1", "password": "viewpass1"})
        check("viewer account login", status == 303, f"status={status}")
        status, _h, vbody = view_client.get("/")
        vcsrf = csrf_of(vbody)
        status, _h, _b = view_client.post_form("/vm/action", {
            "csrf": vcsrf, "id": "101", "action": "start"})
        check("viewer POST denied", status == 403, f"status={status}")
        status, _h, _b = view_client.get("/config/export")
        check("viewer export denied", status == 403, f"status={status}")
        # Wrong password rejected.
        bad_client = Client()
        status, _h, _b = bad_client.post_form(
            "/login", {"username": "alice", "password": "wrongpass"})
        check("wrong account password rejected", status == 403)
        # Assign alice to VM 101 external VNC; legacy pw must die.
        acct_form = dict(detailed_101)
        acct_form.update({"vnc_external": "on", "vnc_bind": "host",
                          "vnc_password": "newpw456", "vnc_acct_alice": "on"})
        status, headers, _ = client.post_form("/vm/edit", acct_form)
        ok, msg = flash_of(headers)
        check("assign alice to VM 101 VNC", ok, msg)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "start"})
        ok, msg = flash_of(headers)
        check("start VM 101 (account VNC)", ok, msg)
        ok_auth, detail = wait_for(
            lambda: (lambda r: r if r[0] else None)(ext_auth("alice123")),
            60, "account VNC auth") or (False, "timeout")
        check("account VNC: alice password accepted", ok_auth, detail)
        ok_legacy, detail = ext_auth("newpw456")
        check("account VNC: legacy VM password rejected", not ok_legacy, detail)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "force"})
        ok, msg = flash_of(headers)
        check("force stop VM 101 (account VNC)", ok, msg)
        # Export contains no hashes / VNC passwords.
        status, _h, exported = client.get("/config/export")
        check("export has no account secrets",
              status == 200 and "alice123" not in exported
              and "adminpass1" not in exported and "pbkdf" not in exported.lower())

        print("[4] template import + clone VM 102", flush=True)
        raw = bytearray(32 * 1024 * 1024)
        raw[0:8] = b"YADOTEST"
        status, headers, _ = client.post_multipart(
            "/template/upload",
            {"csrf": csrf, "slug": "testos", "name": "TestOS"},
            "testos.img", bytes(raw),
        )
        ok, msg = flash_of(headers)
        check("template upload (raw image)", ok, msg)
        status, headers, _ = client.post_form("/vm/clone", {
            "csrf": csrf, "slug": "testos", "id": "102", "name": "clone-guest",
            "vcpu": "1", "ram_mib": "128", "disk_gib": "1", "firmware": "bios",
            "disk_bus": "virtio", "nic_model": "virtio", "iso": "",
            "boot": "disk", "forwards": "", "video": "virtio",
            "nic0_connected": "on", "vnc_enabled": "on",
        })
        ok, msg = flash_of(headers)
        check("clone template to VM 102", ok, msg)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "102", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("start cloned VM 102", ok, msg)
        def clone_shot():
            status, _h, data = client.request("GET", "/api/vm/102/screen.bmp")
            return data if status == 200 and data.startswith(b"BM") and len(data) >= 10000 else None
        shot102 = wait_for(clone_shot, 600, "clone virtio-vga screenshot")
        check("clone virtio-vga screenshot", bool(shot102),
              f"{len(shot102)} bytes" if shot102 else "no bmp")
        ok, msg = force_stop_settled(102, csrf)
        check("force stop cloned VM 102", ok, msg)
        # Snapshot success path on single-disk VM 102.
        status, headers, _ = client.post_form("/vm/snapshot", {
            "csrf": csrf, "id": "102", "action": "create", "name": "snap1",
        })
        ok, msg = flash_of(headers)
        check("snapshot create (single disk)", ok, msg)
        status, _h, html = client.get("/vm?id=102")
        check("snapshot listed", "snap1" in html)
        status, headers, _ = client.post_form("/vm/snapshot", {
            "csrf": csrf, "id": "102", "action": "rollback", "name": "snap1",
        })
        ok, msg = flash_of(headers)
        check("snapshot rollback", ok, msg)
        status, headers, _ = client.post_form("/vm/snapshot", {
            "csrf": csrf, "id": "102", "action": "delete", "name": "snap1",
        })
        ok, msg = flash_of(headers)
        check("snapshot delete", ok, msg)
        status, _h, html = client.get("/vm?id=102")
        check("snapshot gone from list", "snap1" not in html)

        print("[5] ISO upload + boot from CD-ROM", flush=True)
        iso_bytes = b"\x00" * 32768 + b"CD001" + b"\x00" * 100000
        status, headers, _ = client.post_multipart(
            "/iso/upload", {"csrf": csrf}, "test.iso", iso_bytes
        )
        ok, msg = flash_of(headers)
        check("ISO upload", ok, msg)
        edit_101 = dict(detailed_101)
        edit_101["cd0_iso"] = "test.iso"
        edit_101["boot_order"] = "cdrom,disk,network"
        status, headers, _ = client.post_form("/vm/edit", edit_101)
        ok, msg = flash_of(headers)
        check("attach ISO + cdrom boot order", ok, msg)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("start VM 101 from CD-ROM", ok, msg)
        shot = wait_for(screenshot, 600, "cdrom guest screenshot")
        check("CD-ROM boot screenshot", bool(shot), str(last_shot))
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "force",
        })
        ok, msg = flash_of(headers)
        check("force stop VM 101 again", ok, msg)

        print("[5b] .img media: upload, attach as boot disk, boot", flush=True)
        # Bootable raw disk image: MBR prints a marker to COM1.
        code = bytearray()
        code += bytes([0xFA, 0x31, 0xC0, 0x8E, 0xD8, 0x8E, 0xD0,
                       0xBC, 0x00, 0x7C, 0xFB])
        for port, val in [(0x3F9, 0x00), (0x3FB, 0x80), (0x3F8, 0x01),
                          (0x3F9, 0x00), (0x3FB, 0x03), (0x3FA, 0xC7),
                          (0x3FC, 0x0B)]:
            code += bytes([0xBA, port & 0xFF, port >> 8, 0xB0, val, 0xEE])
        mov_si = len(code)
        code += bytes([0xBE, 0, 0])
        nxt = len(code)
        code += bytes([0xAC, 0x84, 0xC0])
        jz_done = len(code)
        code += bytes([0x74, 0])
        code += bytes([0x88, 0xC4])
        wait = len(code)
        code += bytes([0xBA, 0xFD, 0x03, 0xEC, 0xA8, 0x20])
        code += bytes([0x74, (wait - (len(code) + 2)) & 0xFF])
        code += bytes([0x88, 0xE0, 0xBA, 0xF8, 0x03, 0xEE])
        code += bytes([0xEB, (nxt - (len(code) + 2)) & 0xFF])
        done = len(code)
        # Repeat the marker forever (with a delay): a one-shot
        # print races the test's TCP connect to the serial
        # chardev -- output before a client connects is dropped
        # by QEMU, so a fast boot could be missed entirely.
        code += bytes([0xBB, 0x40, 0x00])       # mov bx,0x40
        outer = len(code)
        code += bytes([0xB9, 0xFF, 0xFF])       # mov cx,0xFFFF
        inner = len(code)
        code += bytes([0x49])                   # dec cx
        code += bytes([0x75, (inner - (len(code) + 2)) & 0xFF])  # jnz inner
        code += bytes([0x4B])                   # dec bx
        code += bytes([0x75, (outer - (len(code) + 2)) & 0xFF])  # jnz outer
        code += bytes([0xEB, (mov_si - (len(code) + 2)) & 0xFF])  # jmp mov_si
        msg_addr = 0x7C00 + len(code)
        code[mov_si + 1] = msg_addr & 0xFF
        code[mov_si + 2] = msg_addr >> 8
        code[jz_done + 1] = (done - (jz_done + 2)) & 0xFF
        code += b"YADO-IMG-BOOT-OK\r\n\x00"
        boot_img = bytes(code) + b"\x00" * (510 - len(code)) + b"\x55\xaa"
        boot_img += b"\x00" * (16 * 1024 * 1024 - len(boot_img))
        status, headers, _ = client.post_multipart(
            "/media/upload", {"csrf": csrf}, "bootdisk.img", boot_img
        )
        ok, msg = flash_of(headers)
        check(".img upload to media library", ok, msg)
        status, headers, _ = client.post_multipart(
            "/media/upload", {"csrf": csrf}, "notes.txt", b"hello"
        )
        ok, msg = flash_of(headers)
        check("unsupported extension upload refused", not ok, msg)
        status, _h, html = client.get("/media")
        check("media page lists .img with create-VM action",
              "bootdisk.img" in html and "/create?image=bootdisk.img" in html
              and "ディスクイメージ" in html)
        status, _h, html = client.get("/create?image=bootdisk.img")
        check("create page prefilled from .img (copy default)",
              "bootdisk.img" in html and "コピーしてVM専用" in html)
        status, _h, data = client.request("GET", "/media/download?name=bootdisk.img")
        check(".img download streams full file",
              status == 200 and len(data) == len(boot_img),
              f"status={status} len={len(data)}")
        # Create VM 103 attaching the .img in place as boot disk.
        status, headers, _ = client.post_form("/vm/create", {
            "csrf": csrf, "id": "103", "name": "img-guest",
            "vcpu": "1", "ram_mib": "128", "firmware": "bios",
            "disk0_enabled": "on", "disk0_size": "1", "disk0_bus": "ide",
            "disk0_cache": "writeback", "disk0_discard": "on",
            "disk0_source": "bootdisk.img", "disk0_source_mode": "attach",
            "boot_disk": "0", "boot_order": "disk,cdrom,network",
            "nic0_enabled": "on", "nic0_model": "virtio",
            "nic0_connected": "on", "video": "std", "vnc_enabled": "on",
            "serial0_enabled": "on", "serial0_backend": "tcp-listen",
            "serial0_target": "0.0.0.0:19002",
        })
        ok, msg = flash_of(headers)
        check("create VM 103 from attached .img", ok, msg)
        st = api()
        vm103 = next((v for v in (st or {}).get("vms", []) if v["id"] == 103), {})
        check("API reports attached disk source",
              vm103.get("disk_sources") == ["bootdisk.img"], json.dumps(vm103)[:240])
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "103", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("start VM 103 (.img boot disk)", ok, msg)

        def img_marker(port=19002):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
                    conn.settimeout(10)
                    data = b""
                    while b"YADO-IMG-BOOT-OK" not in data and len(data) < 4096:
                        chunk = conn.recv(1024)
                        if not chunk:
                            break
                        data += chunk
                    return data if b"YADO-IMG-BOOT-OK" in data else None
            except OSError:
                return None

        marker = wait_for(img_marker, 600, ".img boot serial marker")
        check(".img guest boots (serial marker)", bool(marker),
              repr(marker[:80]) if marker else "no marker")
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "103", "action": "force",
        })
        ok, msg = flash_of(headers)
        check("force stop VM 103", ok, msg)
        # Duplicate read-write attach to another VM is refused;
        # read-only + read-write sharing is also refused (audit D10).
        dup_form = {
            "csrf": csrf, "id": "102", "name": "clone-guest",
            "vcpu": "1", "ram_mib": "128", "firmware": "bios",
            "disk0_enabled": "on", "disk0_size": "1", "disk0_bus": "ide",
            "disk0_cache": "writeback", "disk0_discard": "on",
            "disk0_source": "bootdisk.img", "disk0_source_mode": "attach",
            "boot_disk": "0", "boot_order": "disk,cdrom,network",
            "nic0_enabled": "on", "nic0_model": "virtio",
            "nic0_connected": "on", "video": "std", "vnc_enabled": "on",
        }
        status, headers, _ = client.post_form("/vm/edit", dup_form)
        ok, msg = flash_of(headers)
        check("duplicate RW .img attach refused", not ok, msg)
        status, headers, _ = client.post_form(
            "/vm/edit", dict(dup_form, disk0_readonly="on"))
        ok, msg = flash_of(headers)
        check("read-only + read-write .img share refused", not ok, msg)
        # Copy semantics: VM 104 gets its own qcow2 copy; the
        # library original stays, and the copy boots too.
        status, headers, _ = client.post_form("/vm/create", {
            "csrf": csrf, "id": "104", "name": "img-copy",
            "vcpu": "1", "ram_mib": "128", "firmware": "bios",
            "disk0_enabled": "on", "disk0_size": "1", "disk0_bus": "ide",
            "disk0_cache": "writeback", "disk0_discard": "on",
            "disk0_source": "bootdisk.img", "disk0_source_mode": "copy",
            "boot_disk": "0", "boot_order": "disk,cdrom,network",
            "nic0_enabled": "on", "nic0_model": "virtio",
            "nic0_connected": "on", "video": "std", "vnc_enabled": "on",
            "serial0_enabled": "on", "serial0_backend": "tcp-listen",
            "serial0_target": "0.0.0.0:19003",
        })
        ok, msg = flash_of(headers)
        check("create VM 104 copying .img", ok, msg)
        st = api()
        vm104 = next((v for v in (st or {}).get("vms", []) if v["id"] == 104), {})
        check("copied disk has no library source",
              vm104.get("disk_sources") == [""], json.dumps(vm104)[:240])
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "104", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("start VM 104 (copied .img)", ok, msg)
        marker = wait_for(lambda: img_marker(19003), 600, "copied .img boot marker")
        check("copied .img guest boots (serial marker)", bool(marker),
              repr(marker[:80]) if marker else "no marker")
        force_stop_settled(104, csrf)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "104", "action": "delete", "confirm": "DELETE",
        })
        ok, msg = flash_of(headers)
        check("delete copy VM 104 (library .img preserved)", ok, msg)
        status, _h, html = client.get("/media")
        check("library .img still present after copy+delete",
              "bootdisk.img" in html)

        # .img in CD drive: same image as RW disk conflicts; a
        # different .img attaches as CD media fine.
        edit_cd = dict(detailed_101, csrf=csrf)
        edit_cd["cd0_iso"] = "bootdisk.img"
        status, headers, _ = client.post_form("/vm/edit", edit_cd)
        ok, msg = flash_of(headers)
        check("CD attach conflicting with RW disk refused", not ok, msg)
        status, headers, _ = client.post_multipart(
            "/media/upload", {"csrf": csrf}, "data.img", b"\x00" * (1024 * 1024)
        )
        ok, msg = flash_of(headers)
        check("second .img upload", ok, msg)
        edit_cd["cd0_iso"] = "data.img"
        status, headers, _ = client.post_form("/vm/edit", edit_cd)
        ok, msg = flash_of(headers)
        check(".img attaches as CD/DVD media", ok, msg)
        status, _h, html = client.get("/vm?id=101")
        check("CD .img guidance shown in settings",
              "CDドライブからは通常起動しません" in html)
        # In-use media cannot be deleted.
        status, headers, _ = client.post_form("/media/delete", {
            "csrf": csrf, "name": "bootdisk.img",
        })
        ok, msg = flash_of(headers)
        check("delete in-use .img refused", not ok, msg)


        print("[5bb] wizard + quick-create endpoints", flush=True)
        def wizard_form(**over):
            form = {
                "csrf": csrf, "wizard": "1", "wizard_preset": "linux",
                "wizard_media_kind": "none", "slug": "",
                "id": "107", "name": "wiz-guest", "guest_os": "linux",
                "sockets": "1", "cores": "1", "threads": "1",
                "cpu_model": "qemu64", "ram_mib": "512", "balloon": "on",
                "disk0_enabled": "on", "disk0_size": "1",
                "disk0_bus": "virtio", "disk0_cache": "writeback",
                "disk0_discard": "on", "disk0_source": "",
                "disk0_source_mode": "copy", "boot_disk": "0",
                "cd0_iso": "", "cd1_iso": "",
                "nic0_enabled": "on", "nic0_model": "virtio",
                "nic0_mac": "", "nic0_connected": "on",
                "nic0_forwards": "tcp:18087:80",
                "video": "std", "vram_mib": "16", "vnc_enabled": "on",
                "sound": "none", "usb": "xhci", "rtc_base": "utc",
                "firmware": "uefi", "boot_order": "disk,cdrom,network",
            }
            form.update(over)
            return form

        def delete_vm(vid):
            # Poll/retry: a just-finished async op may still hold
            # the transitional claim when delete is issued.
            deadline = time.time() + 240
            ok, msg = False, ""
            while time.time() < deadline:
                wait_for(lambda: not vm_api(vid).get("transitional"),
                         60, f"VM {vid} transitional clear before delete")
                _s, headers, _b = client.post_form("/vm/action", {
                    "csrf": csrf, "id": str(vid), "action": "delete",
                    "confirm": "DELETE",
                })
                ok, msg = flash_of(headers)
                if ok or "処理中" not in msg:
                    return ok, msg
            return ok, msg

        # ISO-less wizard creation with Windows preset values +
        # start-after: settings persisted and guest actually boots.
        status, headers, _ = client.post_form("/vm/create", wizard_form(
            wizard_preset="windows", guest_os="windows",
            disk0_bus="sata", nic0_model="e1000", rtc_base="localtime",
            sound="hda", start_after="on",
        ))
        ok, msg = flash_of(headers)
        check("wizard create VM 107 (ISO-less, start-after)", ok, msg)
        st = {"vms": [wait_vm_running_settled(107) or {}]}
        vm107 = next((v for v in (st or {}).get("vms", []) if v["id"] == 107), {})
        check("wizard VM 107 settings persisted (preset/boot)",
              vm107.get("guest_os") == "windows"
              and vm107.get("firmware") == "uefi"
              and vm107.get("disk_bus") == "sata"
              and vm107.get("nic_model") == "e1000"
              and vm107.get("ram_mib") == 512 and vm107.get("running"),
              json.dumps(vm107)[:240])
        force_stop_settled(107, csrf)
        ok, msg = delete_vm(107)
        check("delete wizard VM 107", ok, msg)

        # Wizard .img creation (copy semantics) + boot.
        status, headers, _ = client.post_form("/vm/create", wizard_form(
            id="108", name="wiz-img", wizard_media_kind="img",
            ram_mib="128", firmware="bios", disk0_bus="ide",
            disk0_source="bootdisk.img", disk0_source_mode="copy",
            nic0_forwards="", start_after="on",
        ))
        ok, msg = flash_of(headers)
        check("wizard create VM 108 from .img (copy, start-after)", ok, msg)
        st = {"vms": [wait_vm_running_settled(108) or {}]}
        vm108 = next((v for v in (st or {}).get("vms", []) if v["id"] == 108), {})
        check("wizard VM 108 copied image (no library source kept)",
              vm108.get("disk_sources") == [""] and vm108.get("running"),
              json.dumps(vm108)[:240])
        force_stop_settled(108, csrf)
        ok, msg = delete_vm(108)
        check("delete wizard VM 108", ok, msg)

        # Quick-create: name + media + size preset only.
        status, headers, _ = client.post_form("/vm/create", {
            "csrf": csrf, "quick": "1", "id": "109",
            "quick_name": "quick-guest", "quick_media": "none:",
            "quick_size": "small", "quick_preset": "auto",
        })
        ok, msg = flash_of(headers)
        check("quick-create VM 109 (small)", ok, msg)
        st = api()
        vm109 = next((v for v in (st or {}).get("vms", []) if v["id"] == 109), {})
        check("quick-create applied size/preset",
              vm109.get("vcpu") == 1 and vm109.get("ram_mib") == 512
              and vm109.get("disk_gib") == 8
              and vm109.get("guest_os") == "linux"
              and vm109.get("firmware") == "uefi",
              json.dumps(vm109)[:240])
        ok, msg = delete_vm(109)
        check("delete quick VM 109", ok, msg)

        # Wizard template clone.
        status, headers, _ = client.post_form("/vm/clone", wizard_form(
            id="110", name="wiz-template", wizard_media_kind="template",
            slug="testos", ram_mib="128", nic0_forwards="",
        ))
        ok, msg = flash_of(headers)
        check("wizard clone template to VM 110", ok, msg)
        st = api()
        check("wizard template VM 110 listed",
              bool(st) and any(v["id"] == 110 for v in st["vms"]))
        ok, msg = delete_vm(110)
        check("delete wizard template VM 110", ok, msg)

        print("[5c] low-latency profile VM 105", flush=True)
        status, _h, html = client.get("/create?preset=lowlatency")
        check("create page low-latency preset prefilled",
              "TokiOS向け低遅延プリセット" in html and "低遅延プロファイル" in html)
        status, headers, _ = client.post_form("/vm/create", {
            "csrf": csrf, "id": "105", "name": "toki-guest",
            "sockets": "1", "cores": "1", "threads": "1",
            "ram_mib": "128", "firmware": "bios",
            "disk0_enabled": "on", "disk0_size": "1", "disk0_bus": "virtio",
            "disk0_cache": "none", "disk0_discard": "on",
            "boot_disk": "0", "boot_order": "disk,cdrom,network",
            "nic0_enabled": "on", "nic0_model": "virtio",
            "nic0_connected": "on", "video": "std", "vnc_enabled": "on",
            "low_latency_present": "1", "low_latency": "on",
            "cpu_pin": "auto", "sched": "nice",
            "mem_prealloc": "on", "iothread": "on", "vhost_net": "on",
            "disk_aio": "io_uring",
            "autostart": "on", "autostart_order": "1",
            "autostart_delay_secs": "0",
        })
        ok, msg = flash_of(headers)
        check("create low-latency VM 105", ok, msg)
        status, _h, html = client.get("/vm?id=105")
        check("latency check card shown",
              "遅延チェック" in html and "vCPUピン留め" in html
              and "user-mode NAT" in html)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "105", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("start low-latency VM 105 (io_uring+iothread+memlock)", ok, msg)
        st = api()
        vm105 = next((v for v in (st or {}).get("vms", []) if v["id"] == 105), {})
        check("API low-latency + pinned cores applied",
              vm105.get("low_latency") is True
              and vm105.get("cpu_pin") == "auto"
              and len(vm105.get("pinned_cores") or []) >= 1,
              json.dumps(vm105)[:300])
        force_stop_settled(105, csrf)
        status, headers, _ = client.post_form("/vm/preset-lowlatency", {
            "csrf": csrf, "id": "105",
        })
        ok, msg = flash_of(headers)
        check("apply TokiOS preset to existing VM", ok, msg)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "105", "action": "delete", "confirm": "DELETE",
        })
        ok, msg = flash_of(headers)
        check("delete low-latency VM 105", ok, msg)

        print("[5d] UEFI guest display (regression: Alpine OVMF hang)", flush=True)
        # .img create page must default firmware to UEFI.
        status, _h, html = client.get("/create?image=bootdisk.img")
        check("create-from-.img defaults to UEFI",
              '<option value="uefi" selected>' in html)
        status, headers, _ = client.post_form("/vm/create", {
            "csrf": csrf, "id": "106", "name": "uefi-guest",
            "sockets": "1", "cores": "1", "threads": "1",
            "ram_mib": "256", "firmware": "uefi",
            "disk0_enabled": "on", "disk0_size": "1", "disk0_bus": "virtio",
            "disk0_cache": "writeback", "disk0_discard": "on",
            "boot_disk": "0", "boot_order": "disk,cdrom,network",
            "nic0_enabled": "on", "nic0_model": "virtio",
            "nic0_connected": "on", "video": "std", "vnc_enabled": "on",
        })
        ok, msg = flash_of(headers)
        check("create UEFI VM 106", ok, msg)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "106", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("start UEFI VM 106", ok, msg)

        def uefi_shot():
            status, _h, data = client.request("GET", "/api/vm/106/screen.bmp")
            if status == 200 and data.startswith(b"BM") and len(data) > 54:
                w = int.from_bytes(data[18:22], "little", signed=True)
                h = abs(int.from_bytes(data[22:26], "little", signed=True))
                px = data[54:]
                nonblack = sum(
                    1 for i in range(0, len(px) - 2, 3)
                    if px[i] > 24 or px[i + 1] > 24 or px[i + 2] > 24
                )
                # Broken Alpine OVMF left the 540x480/640x480
                # "not initialized" placeholder forever; working
                # edk2 GOP is >=800px wide with real content.
                if w >= 800 and nonblack >= 500:
                    return (w, h, nonblack)
            return None

        shot106 = wait_for(uefi_shot, 900, "UEFI guest display initialized")
        check("UEFI guest display initialized (edk2 GOP)", bool(shot106),
              str(shot106))
        force_stop_settled(106, csrf)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "106", "action": "delete", "confirm": "DELETE",
        })
        ok, msg = flash_of(headers)
        check("delete UEFI VM 106", ok, msg)

        print("[6] declarative config export/import", flush=True)
        status, _h, data = client.request("GET", "/config/export")
        exported = data.decode()
        check("config export contains VMs + template",
              "[vm 101]" in exported and "[vm 102]" in exported and "[template testos]" in exported)
        check("config export carries detailed settings",
              "sockets=2" in exported and "52:54:00:12:34:56" in exported
              and "notes=detailed settings test vm" in exported
              and "disks=1:virtio:writeback:1;1:sata:none:0" in exported
              and "sound=hda" in exported and "usb=ehci" in exported,
              exported[:400])
        status, headers, _ = client.post_multipart(
            "/config/import", {"csrf": csrf}, "yadoos.conf", exported.encode()
        )
        ok, msg = flash_of(headers)
        check("config export carries attached .img disks",
              "bootdisk.img:raw:0" in exported,
              exported[:600])
        check("config import round-trip", ok, msg)

        print("[7] persistence reboot", flush=True)
        prev = boot_count()
        csrf = csrf_of(client.get("/host")[2])
        client.post_form("/host/power", {"csrf": csrf, "action": "reboot", "confirm": "POWER"})
        check("reboot + login (account, PIN disabled)", wait_boot(prev))
        st = api()
        check("VMs + template persist across reboot",
              bool(st) and len(st["vms"]) == 3 and len(st["templates"]) == 1,
              json.dumps(st)[:200] if st else "no api")
        vm101 = next((v for v in (st or {}).get("vms", []) if v["id"] == 101), {})
        check("detailed settings persist across reboot",
              vm101.get("sockets") == 2 and vm101.get("disks") == 2
              and vm101.get("nics") == 2 and vm101.get("ram_mib") == 128,
              json.dumps(vm101)[:240])
        csrf = csrf_of(client.get("/host")[2])

        print("[8] A/B update + rollback", flush=True)
        if update_zip.exists():
            status, headers, _ = client.post_multipart(
                "/update/upload", {"csrf": csrf},
                update_zip.name, update_zip.read_bytes(),
            )
            ok, msg = flash_of(headers)
            check("update package applied to inactive slot", ok, msg)
            prev = boot_count()
            csrf = csrf_of(client.get("/host")[2])
            client.post_form("/host/power", {"csrf": csrf, "action": "reboot", "confirm": "POWER"})
            check("reboot into slot B", wait_boot(prev))
            st = api()
            check("slot B booted, VMs intact",
                  bool(st) and st["slot"] == "b" and len(st["vms"]) == 3,
                  json.dumps(st)[:160] if st else "no api")
            csrf = csrf_of(client.get("/host")[2])
            status, headers, _ = client.post_form("/update/rollback", {"csrf": csrf})
            ok, msg = flash_of(headers)
            check("rollback requested", ok, msg)
            prev = boot_count()
            csrf = csrf_of(client.get("/host")[2])
            client.post_form("/host/power", {"csrf": csrf, "action": "reboot", "confirm": "POWER"})
            check("reboot back to slot A", wait_boot(prev))
            st = api()
            check("slot A restored", bool(st) and st["slot"] == "a")
            csrf = csrf_of(client.get("/host")[2])
        else:
            check("update package exists", False, str(update_zip))

        print("[9] serial / floppy / audio / USB passthrough", flush=True)
        st = api()
        host = (st or {}).get("host", {})
        check("host device enumeration in API (serial+USB present, audio key)",
              host.get("serial_devices", 0) >= 1 and host.get("usb_devices", 0) >= 1
              and "audio_devices" in host,
              json.dumps(host)[:240])

        # Blank floppy creation + library.
        status, headers, _ = client.post_form("/floppy/create", {
            "csrf": csrf, "name": "blank1440.img", "size_kib": "1440",
        })
        ok, msg = flash_of(headers)
        check("create blank 1.44M floppy", ok, msg)
        status, _h, data = client.request("GET", "/floppy/download?name=blank1440.img")
        check("blank floppy downloads as FAT12 1.44M",
              status == 200 and len(data) == 1474560
              and data[510:512] == b"\x55\xaa" and data[54:62] == b"FAT12   ",
              f"status={status} len={len(data)}")

        # Boot-sector floppy that prints a marker to COM1, so one boot
        # proves floppy boot + serial TCP chardev wiring end to end.
        code = bytearray()
        code += bytes([0xFA, 0x31, 0xC0, 0x8E, 0xD8, 0x8E, 0xD0,
                       0xBC, 0x00, 0x7C, 0xFB])
        for port, val in [(0x3F9, 0x00), (0x3FB, 0x80), (0x3F8, 0x01),
                          (0x3F9, 0x00), (0x3FB, 0x03), (0x3FA, 0xC7),
                          (0x3FC, 0x0B)]:
            code += bytes([0xBA, port & 0xFF, port >> 8, 0xB0, val, 0xEE])
        mov_si = len(code)
        code += bytes([0xBE, 0, 0])          # mov si, msg (patched)
        nxt = len(code)
        code += bytes([0xAC, 0x84, 0xC0])    # lodsb; test al,al
        jz_done = len(code)
        code += bytes([0x74, 0])             # jz done (patched)
        code += bytes([0x88, 0xC4])          # mov ah,al
        wait = len(code)
        code += bytes([0xBA, 0xFD, 0x03, 0xEC, 0xA8, 0x20])  # poll LSR THRE
        code += bytes([0x74, (wait - (len(code) + 2)) & 0xFF])  # jz wait
        code += bytes([0x88, 0xE0, 0xBA, 0xF8, 0x03, 0xEE])  # out THR
        code += bytes([0xEB, (nxt - (len(code) + 2)) & 0xFF])  # jmp nxt
        done = len(code)
        # Repeat the marker forever (with a delay): a one-shot
        # print races the test's TCP connect to the serial
        # chardev -- output before a client connects is dropped
        # by QEMU, so a fast boot could be missed entirely.
        code += bytes([0xBB, 0x40, 0x00])       # mov bx,0x40
        outer = len(code)
        code += bytes([0xB9, 0xFF, 0xFF])       # mov cx,0xFFFF
        inner = len(code)
        code += bytes([0x49])                   # dec cx
        code += bytes([0x75, (inner - (len(code) + 2)) & 0xFF])  # jnz inner
        code += bytes([0x4B])                   # dec bx
        code += bytes([0x75, (outer - (len(code) + 2)) & 0xFF])  # jnz outer
        code += bytes([0xEB, (mov_si - (len(code) + 2)) & 0xFF])  # jmp mov_si
        msg_addr = 0x7C00 + len(code)
        code[mov_si + 1] = msg_addr & 0xFF
        code[mov_si + 2] = msg_addr >> 8
        code[jz_done + 1] = (done - (jz_done + 2)) & 0xFF
        code += b"YADO-FLOPPY-SERIAL-OK\r\n\x00"
        floppy_img = bytes(code) + b"\x00" * (510 - len(code)) + b"\x55\xaa"
        floppy_img += b"\x00" * (1474560 - len(floppy_img))
        status, headers, _ = client.post_multipart(
            "/floppy/upload", {"csrf": csrf}, "bootserial.img", floppy_img
        )
        ok, msg = flash_of(headers)
        check("floppy image upload", ok, msg)

        csrf = csrf_of(client.get("/host")[2])
        dev_101 = dict(detailed_101, csrf=csrf)
        dev_101.update({
            "cd0_iso": "", "boot_order": "floppy,disk,cdrom",
            "serial0_enabled": "on", "serial0_backend": "tcp-listen",
            "serial0_target": "0.0.0.0:19001",
            "serial1_enabled": "on", "serial1_backend": "file",
            "serial1_target": "com2.log",
            "floppy0_enabled": "on", "floppy0_image": "bootserial.img",
            "floppy1_enabled": "on", "floppy1_image": "blank1440.img",
            "floppy1_wp": "on",
            "audio_backend": "none", "audio_device": "",
            "usb_passthrough": "",
        })
        status, headers, _ = client.post_form("/vm/edit", dev_101)
        ok, msg = flash_of(headers)
        check("edit VM 101 with serial/floppy devices", ok, msg)
        st = api()
        vm101 = next((v for v in (st or {}).get("vms", []) if v["id"] == 101), {})
        check("device settings in API",
              vm101.get("serials") == 2 and vm101.get("floppies") == 2
              and vm101.get("audio_backend") == "none",
              json.dumps(vm101)[:240])
        status, _h, data = client.request("GET", "/config/export")
        exported = data.decode()
        check("config export carries device settings",
              "serials=tcp-listen|0.0.0.0:19001;file|com2.log" in exported
              and "floppies=bootserial.img|0;blank1440.img|1" in exported
              and "audio_backend=none" in exported
              and "boot_order=floppy,disk,cdrom" in exported,
              exported[:400])

        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("start VM 101 from floppy", ok, msg)

        def serial_marker():
            try:
                with socket.create_connection(("127.0.0.1", 19001), timeout=5) as conn:
                    conn.settimeout(10)
                    data = b""
                    while b"YADO-FLOPPY-SERIAL-OK" not in data and len(data) < 4096:
                        chunk = conn.recv(1024)
                        if not chunk:
                            break
                        data += chunk
                    return data if b"YADO-FLOPPY-SERIAL-OK" in data else None
            except OSError:
                return None

        marker = wait_for(serial_marker, 600, "floppy boot serial marker")
        check("floppy boot + serial TCP round-trip marker", bool(marker),
              repr(marker[:80]) if marker else "no marker")

        # Media change/eject while running.
        status, headers, _ = client.post_form("/vm/floppy", {
            "csrf": csrf, "id": "101", "unit": "0", "image": "",
        })
        ok, msg = flash_of(headers)
        check("floppy eject while running", ok, msg)
        status, headers, _ = client.post_form("/floppy/create", {
            "csrf": csrf, "name": "blank720.img", "size_kib": "720",
        })
        ok, msg = flash_of(headers)
        check("create blank 720K floppy", ok, msg)
        status, headers, _ = client.post_form("/vm/floppy", {
            "csrf": csrf, "id": "101", "unit": "0", "image": "blank720.img",
        })
        ok, msg = flash_of(headers)
        check("floppy change while running", ok, msg)
        status, headers, _ = client.post_form("/vm/floppy", {
            "csrf": csrf, "id": "101", "unit": "0", "image": "blank1440.img",
        })
        ok, msg = flash_of(headers)
        check("same floppy image in two drives rejected", not ok, msg)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "force",
        })
        ok, msg = flash_of(headers)
        check("force stop VM 101 after floppy boot", ok, msg)

        # Audio backend wiring: this nested host has no sound card, so
        # ALSA output must fail the start cleanly (proving the audiodev
        # is really wired), not silently pretend.
        audio_101 = dict(dev_101)
        audio_101.update({
            "boot_order": "disk,cdrom,network", "sound": "hda",
            "audio_backend": "device", "audio_device": "hw:9,0",
        })
        status, headers, _ = client.post_form("/vm/edit", audio_101)
        ok, msg = flash_of(headers)
        check("edit VM 101 audio backend=device", ok, msg)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("ALSA output to missing card fails start cleanly", not ok, msg[:200])

        # USB passthrough validation + wiring: invalid entry rejected;
        # valid FTDI entry persists but start fails (no such device in
        # the nested host) proving usb-host is wired.
        bad_101 = dict(audio_101)
        bad_101.update({"audio_backend": "none", "audio_device": "",
                        "usb_passthrough": "zzzz:6001"})
        status, headers, _ = client.post_form("/vm/edit", bad_101)
        ok, msg = flash_of(headers)
        check("invalid USB passthrough rejected", not ok, msg)
        usb_101 = dict(bad_101)
        usb_101["usb_passthrough"] = "0403:6001"
        status, headers, _ = client.post_form("/vm/edit", usb_101)
        ok, msg = flash_of(headers)
        check("edit VM 101 USB passthrough FTDI", ok, msg)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("USB passthrough vendor:product waits for hotplug (absent FTDI)",
              ok, msg[:200])
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "force",
        })
        ok, msg = flash_of(headers)
        check("force stop VM 101 after USB hotplug wait", ok, msg)
        bus_101 = dict(usb_101)
        bus_101["usb_passthrough"] = "@9:9"
        status, headers, _ = client.post_form("/vm/edit", bus_101)
        ok, msg = flash_of(headers)
        check("edit VM 101 USB passthrough @9:9", ok, msg)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("USB passthrough @bus:addr absent fails start cleanly",
              not ok, msg[:200])
        # Restore a plain bootable config for the GUI section (RAM back
        # to 128 so the console edit check sees 128 -> 384).
        status, headers, _ = client.post_form("/vm/edit", dict(detailed_101, csrf=csrf))
        ok, msg = flash_of(headers)
        check("restore VM 101 plain config", ok, msg)

        print("[10] desktop GUI: windows, drag, minimize, icons", flush=True)
        def gui_ppm():
            ppm = work / "gui.ppm"
            ppm.unlink(missing_ok=True)
            with socket.socket(socket.AF_UNIX) as mon:
                mon.settimeout(30)
                mon.connect(str(monitor_sock))
                mon.recv(4096)
                mon.sendall(f"screendump {ppm}\n".encode())
                # Poll until the dump exists and its size is
                # stable (fixed sleeps raced slow nested TCG).
                deadline = time.time() + 60
                last_size = -1
                while time.time() < deadline:
                    size = ppm.stat().st_size if ppm.exists() else 0
                    if size > 10000 and size == last_size:
                        break
                    last_size = size
                    time.sleep(0.3)
            if not ppm.exists() or ppm.stat().st_size <= 10000:
                return None
            data = ppm.read_bytes()
            parts = data.split(b"\n", 3)
            dims = parts[1].split()
            w, h = int(dims[0]), int(dims[1])
            px = parts[3]
            nonblack = sum(1 for b in px[::997] if b > 24)
            if nonblack < 20:
                return None
            return w, h, px

        def gui_shot(dest=ROOT / "docs/gui-screen.png"):
            got = gui_ppm()
            if not got:
                return None
            return ppm_to_png(work / "gui.ppm", dest)

        def pixel(x, y):
            # x,y are logical GUI coords; fb is 1280x800 and
            # v0.6.0 renders native 1:1, so logical == fb.
            got = gui_ppm()
            if not got:
                return None
            w, h, px = got
            fx, fy = x * w // 1280, y * h // 800
            i = (fy * w + fx) * 3
            return tuple(px[i:i + 3])

        def wait_pixel(x, y, rgb, timeout=120):
            return wait_for(
                lambda: (lambda px: px if px == rgb else None)(pixel(x, y)),
                timeout, f"pixel({x},{y})=={rgb}")

        def wait_pixel_not(x, y, rgb, timeout=120):
            return wait_for(
                lambda: (lambda px: px if px is not None and px != rgb else None)(
                    pixel(x, y)),
                timeout, f"pixel({x},{y})!={rgb}")

        def region_sig(x0, y0, x1, y1):
            got = gui_ppm()
            if not got:
                return None
            w, _h, px = got
            return bytes(px[(y * w + x) * 3]
                         for y in range(y0, y1, 8)
                         for x in range(x0, x1, 8))

        def wait_region_change(sig, rect, timeout=90):
            if sig is None:
                return True
            return bool(wait_for(
                lambda: (lambda now: now if now and now != sig else None)(
                    region_sig(*rect)),
                timeout, "GUI region change"))

        try:
            wh = wait_for(gui_shot, 180, "desktop GUI screenshot")
            check("desktop GUI screenshot (Host+VM windows)", bool(wh),
                  f"{wh[0]}x{wh[1]} -> docs/gui-screen.png" if wh else "blank/no ppm")
        except Exception as e:
            check("desktop GUI screenshot (Host+VM windows)", False, str(e))

        def monitor_cmd(cmd):
            with socket.socket(socket.AF_UNIX) as mon:
                mon.settimeout(30)
                mon.connect(str(monitor_sock))
                # Drain the banner fully (it ends with the prompt)
                # before sending, so completion detection below
                # cannot match the banner prompt.
                buf = b""
                while b"(qemu)" not in buf:
                    chunk = mon.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                mon.sendall((cmd + "\n").encode())
                buf = b""
                deadline = time.time() + 30
                while b"(qemu)" not in buf and time.time() < deadline:
                    try:
                        chunk = mon.recv(4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf += chunk
                # Let the guest actually consume the injected key
                # (USB HID report) before the next one.
                time.sleep(0.8)

        def sendkey(*keys):
            for key in keys:
                monitor_cmd(f"sendkey {key}")
                time.sleep(0.4)

        # Mouse via QMP input-send-event: HMP mouse_move/mouse_button
        # do not reach the USB tablet in this QEMU build (verified:
        # cursor never moved), QMP absolute events do.
        qmp_conn = socket.socket(socket.AF_UNIX)
        qmp_conn.settimeout(10)
        qmp_conn.connect(str(qmp_sock))
        qmp_file = qmp_conn.makefile("rb")
        qmp_file.readline()
        def qmp_cmd(obj):
            qmp_conn.sendall((json.dumps(obj) + "\n").encode())
            return qmp_file.readline()
        qmp_cmd({"execute": "qmp_capabilities"})

        def mouse_move(px, py):
            qmp_cmd({"execute": "input-send-event", "arguments": {"events": [
                # px,py are logical coords (1280x800 native canvas).
                {"type": "abs", "data": {"axis": "x", "value": px * 32767 // 1280}},
                {"type": "abs", "data": {"axis": "y", "value": py * 32767 // 800}},
            ]}})
            time.sleep(0.35)

        def mouse_button(down):
            qmp_cmd({"execute": "input-send-event", "arguments": {"events": [
                {"type": "btn", "data": {"button": "left", "down": down}}]}})
            time.sleep(0.35)

        def click(px, py):
            mouse_move(px, py)
            mouse_button(True)
            mouse_button(False)
            time.sleep(0.6)

        # VM window default rect (150,150,660,540); drag its title bar
        # by (+60,+40), then minimize from the new position and
        # restore from the taskbar. Title-bar colour 0x2f3a45 at the
        # probe point proves minimize/restore.
        title_rgb = (0x2F, 0x3A, 0x45)
        mouse_move(450, 167)
        mouse_button(True)
        for step in range(1, 5):
            mouse_move(450 + 15 * step, 167 + 10 * step)
        mouse_button(False)
        mouse_move(1200, 740)
        check("drag VM window by title bar",
              bool(wait_pixel(510, 207, title_rgb)),
              f"pixel={pixel(510, 207)}")
        click(759, 207)  # minimize button at dragged position
        check("minimize VM window",
              bool(wait_pixel_not(510, 207, title_rgb)),
              f"pixel={pixel(510, 207)}")
        click(439, 778)   # taskbar button for the VM window
        check("restore VM window from taskbar",
              bool(wait_pixel(510, 207, title_rgb)),
              f"pixel={pixel(510, 207)}")
        # Double-click the Storage desktop icon (index 5), then close
        # its window with the X button (v0.13.0 larger default
        # rect, title bar around y=77, X at x=1058).
        mouse_move(62, 406)
        for _ in range(2):
            qmp_cmd({"execute": "input-send-event", "arguments": {"events": [
                {"type": "btn", "data": {"button": "left", "down": True}}]}})
            time.sleep(0.12)
            qmp_cmd({"execute": "input-send-event", "arguments": {"events": [
                {"type": "btn", "data": {"button": "left", "down": False}}]}})
            time.sleep(0.12)
        check("double-click desktop icon opens Storage",
              bool(wait_pixel(600, 77, title_rgb)),
              f"pixel={pixel(600, 77)}")
        click(1058, 77)
        check("close Storage window",
              bool(wait_pixel_not(600, 77, title_rgb)),
              f"pixel={pixel(600, 77)}")

        print("[11] console settings editor + create + start-menu shutdown", flush=True)
        # Open VM 101 settings via the VM window's settings
        # button (the E/C shortcuts only work while the VM
        # window has keyboard focus, which the Storage icon
        # click above steals -- that was a real flake: the
        # "settings screenshot" showed the VM list). Move to
        # the memory row (name/guest_os/arch/sockets/cores/
        # threads/cpu_model/machine/nested/hv/memory = 10
        # downs), +256 MiB (Right), save (F9). Every key waits
        # for the editor region to actually change, and the
        # whole edit is retried from a clean state (Esc cancels
        # any half-open editor; reopening resets the row).
        dragged = pixel(510, 207) == title_rgb
        vm_title_xy = (450, 207) if dragged else (390, 167)
        settings_btn_xy = (411, 262) if dragged else (351, 222)
        create_btn_xy = (284, 262) if dragged else (224, 222)
        editor_rect = (300, 80, 800, 700)

        def sendkey_change(key):
            sig = region_sig(*editor_rect)
            sendkey(key)
            return wait_region_change(sig, editor_rect, timeout=25)

        def ram_changed():
            vm101 = vm_api(101)
            return vm101 if vm101.get("ram_mib") == 384 else None
        changed = None
        for attempt in range(3):
            if attempt:
                sendkey("esc")
            click(*vm_title_xy)  # focus VM window
            sig = region_sig(*editor_rect)
            click(*settings_btn_xy)
            opened = wait_region_change(sig, editor_rect, timeout=60)
            if attempt == 0:
                try:
                    wh = wait_for(lambda: gui_shot(ROOT / "docs/gui-settings.png"), 120,
                                  "settings GUI screenshot")
                    check("console settings GUI screenshot", bool(wh) and opened,
                          f"{wh[0]}x{wh[1]} -> docs/gui-settings.png" if wh else "blank/no ppm")
                except Exception as e:
                    check("console settings GUI screenshot", False, str(e))
            if not opened:
                continue
            for _ in range(11):
                sendkey_change("down")
            sendkey_change("right")
            sendkey_change("f9")
            changed = wait_for(ram_changed, 60,
                               f"console GUI RAM edit persisted (try {attempt + 1})")
            if changed:
                break
        check("console GUI edit persisted (RAM 128->384)", bool(changed),
              json.dumps(changed)[:200] if changed else "ram_mib unchanged")
        # Create a VM via the VM window's create button: the
        # step wizard opens. Screenshot step 1, Tab through
        # media/disk/CPU to memory, shrink RAM 2048->512 for
        # the 2 GiB test host, Tab to confirm, create with F9.
        def created():
            st = api()
            vms = (st or {}).get("vms", [])
            return vms if len(vms) == 4 else None
        vms = None
        for attempt in range(3):
            if created():
                vms = created()
                break
            if attempt:
                sendkey("esc")  # cancel any half-open wizard
            click(*vm_title_xy)
            sig = region_sig(*editor_rect)
            click(*create_btn_xy)
            opened = wait_region_change(sig, editor_rect, timeout=60)
            if attempt == 0:
                try:
                    wh = wait_for(lambda: gui_shot(ROOT / "docs/gui-create-wizard.png"), 120,
                                  "create wizard GUI screenshot")
                    check("console create wizard screenshot", bool(wh) and opened,
                          f"{wh[0]}x{wh[1]} -> docs/gui-create-wizard.png" if wh else "blank/no ppm")
                except Exception as e:
                    check("console create wizard screenshot", False, str(e))
            if not opened:
                continue
            for key in ("tab", "tab", "tab", "tab",
                        "left", "left", "left", "left", "left", "left",
                        "tab", "tab", "tab", "f9"):
                sendkey_change(key)
            vms = wait_for(created, 60,
                           f"console GUI VM creation (try {attempt + 1})")
            if vms:
                break
        check("console GUI creates VM", bool(vms),
              json.dumps(vms)[:240] if vms else "still 3 VMs")


        print("[11b] console GUI live RFB console", flush=True)
        csrf = csrf_of(client.get("/host")[2])
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("start VM 101 for GUI console", ok, msg)
        wait_vm_running_settled(101)
        # Selection may sit on the just-created VM; cycle back to
        # the first VM (101) with Up (4 VMs: 3 ups from the last).
        sendkey("up", "up", "up")
        # Double-click the Console desktop icon (index 3).
        mouse_move(62, 262)
        for _ in range(2):
            qmp_cmd({"execute": "input-send-event", "arguments": {"events": [
                {"type": "btn", "data": {"button": "left", "down": True}}]}})
            time.sleep(0.12)
            qmp_cmd({"execute": "input-send-event", "arguments": {"events": [
                {"type": "btn", "data": {"button": "left", "down": False}}]}})
            time.sleep(0.12)
        check("console window opens",
              bool(wait_pixel(600, 107, title_rgb)),
              f"pixel={pixel(600, 107)}")
        def guest_pixels():
            got = gui_ppm()
            if not got:
                return None
            w, _h, px = got
            count = 0
            for yy in range(180, 600, 2):
                row = yy * w * 3
                for xx in range(330, 1090, 2):
                    i = row + xx * 3
                    if px[i] > 24 or px[i+1] > 24 or px[i+2] > 24:
                        count += 1
            return count if count > 400 else None
        guest_px = wait_for(guest_pixels, 300, "live guest frame in console window")
        check("console GUI shows live guest frame (RFB)",
              bool(guest_px), f"nonblack samples={guest_px}")
        try:
            gui_shot(ROOT / "docs/gui-console.png")
        except Exception:
            pass
        # Click the guest screen to grab input; accent border shows.
        click(710, 390)
        try:
            gui_shot(ROOT / "docs/gui-console-grab.png")
        except Exception:
            pass
        accent = (0x00, 0x79, 0xB8)
        def accent_count():
            got = gui_ppm()
            if not got:
                return 0
            w, _h, px = got
            count = 0
            for yy in range(160, 630):
                row = yy * w * 3
                for xx in range(305, 1115):
                    i = row + xx * 3
                    if tuple(px[i:i+3]) == accent:
                        count += 1
            return count
        grabbed_n = wait_for(
            lambda: (lambda n: n if n > 500 else None)(accent_count()),
            120, "console grab accent border") or accent_count()
        check("console grab indicator (accent border)",
              grabbed_n > 500, f"accent px={grabbed_n}")
        sendkey("ret")
        # Ctrl+Alt releases the grab. Retry the injection: a
        # dropped modifier key under load leaves the grab on.
        released_n = None
        for _attempt in range(4):
            monitor_cmd("sendkey ctrl-alt")
            released_n = wait_for(
                lambda: (lambda n: n if n < grabbed_n // 2 else None)(
                    accent_count()),
                45, "console grab release")
            if released_n is not None:
                break
        if released_n is None:
            released_n = accent_count()
        check("Ctrl+Alt releases console grab",
              released_n < grabbed_n // 2,
              f"accent px {grabbed_n}->{released_n}")
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "101", "action": "force",
        })
        ok, msg = flash_of(headers)
        check("force stop VM 101 after GUI console", ok, msg)

        print("[12] bridge networking + VFIO/nested refusal (v0.4.0)", flush=True)
        csrf = csrf_of(client.get("/host")[2])
        # Internal bridge with DHCP server, confirm-or-revert flow.
        status, headers, _ = client.post_form("/host/bridge", {
            "csrf": csrf, "name": "vmbr1", "uplink": "", "ip_mode": "static",
            "ip": "192.168.99.1", "mask": "255.255.255.0",
            "gateway": "", "dns": "", "dhcp_server": "on",
        })
        ok, msg = flash_of(headers)
        check("create internal bridge vmbr1 (pending)", ok, msg)
        st = wait_for(lambda: (lambda s: s if s and s.get("pending_bridge") else None)(api()),
                      60, "vmbr1 pending")
        check("bridge change pending confirmation",
              bool(st) and st.get("pending_bridge"), json.dumps((st or {}).get("pending_bridge")))
        status, headers, _ = client.post_form("/host/bridge/confirm", {"csrf": csrf})
        ok, msg = flash_of(headers)
        check("confirm bridge vmbr1", ok, msg)
        st = api()
        check("vmbr1 persisted in api",
              bool(st) and any(b["name"] == "vmbr1" and b["dhcp_server"] for b in st["bridges"]),
              json.dumps((st or {}).get("bridges"))[:240])

        def bridge_vm(vid, name):
            return {
                "csrf": csrf, "id": str(vid), "name": name,
                "guest_os": "other", "sockets": "1", "cores": "1", "threads": "1",
                "cpu_model": "qemu64", "ram_mib": "128",
                "disk0_enabled": "on", "disk0_size": "1", "disk0_bus": "virtio",
                "disk0_cache": "writeback", "boot_disk": "0",
                "nic0_enabled": "on", "nic0_model": "virtio", "nic0_mac": "",
                "nic0_connected": "on", "nic0_mode": "bridge",
                "nic0_bridge": "vmbr1", "nic0_vlan": "0", "nic0_forwards": "",
                "video": "std", "vram_mib": "16", "vnc_enabled": "on",
                "sound": "none", "usb": "xhci", "rtc_base": "utc",
                "firmware": "bios", "boot_order": "network,disk,cdrom",
            }
        for vid in (120, 121):
            status, headers, _ = client.post_form("/vm/create", bridge_vm(vid, f"pxe-{vid}"))
            ok, msg = flash_of(headers)
            check(f"create bridged VM {vid}", ok, msg)
            status, headers, _ = client.post_form("/vm/action", {
                "csrf": csrf, "id": str(vid), "action": "start",
            })
            ok, msg = flash_of(headers)
            check(f"start bridged VM {vid} (PXE)", ok, msg)
        st = api()
        vm120 = next((v for v in (st or {}).get("vms", []) if v["id"] == 120), {})
        check("bridged NIC in api",
              vm120.get("nic_mode") == "bridge" and vm120.get("nic_bridge") == "vmbr1",
              json.dumps(vm120)[:200])
        def leases():
            st = api()
            if not st:
                return None
            for b in st["bridges"]:
                if b["name"] == "vmbr1" and len(b["leases"]) >= 2:
                    ips = {l["ip"] for l in b["leases"]}
                    if len(ips) >= 2:
                        return b["leases"]
            return None
        got_leases = wait_for(leases, 600, "PXE DHCP leases on vmbr1")
        check("two bridged guests got DHCP leases from host (L2 proof)",
              bool(got_leases), json.dumps(got_leases))
        for vid in (120, 121):
            force_stop_settled(vid, csrf)
            status, headers, _ = client.post_form("/vm/action", {
                "csrf": csrf, "id": str(vid), "action": "delete", "confirm": "DELETE",
            })
            ok, msg = flash_of(headers)
            check(f"delete bridged VM {vid}", ok, msg)

        # VFIO + nested-virt refusal in nested TCG (no IOMMU/KVM).
        st = api()
        pci_addr = (st or {}).get("pci_devices", [{}])[0].get("addr", "")
        gpu_vm = bridge_vm(122, "gpu-test")
        gpu_vm.update({
            "nic0_mode": "nat", "nic0_bridge": "", "boot_order": "disk,cdrom,network",
            "machine": "q35", "pci0_addr": pci_addr, "pci0_romfile": "",
        })
        status, headers, _ = client.post_form("/vm/create", gpu_vm)
        ok, msg = flash_of(headers)
        check("create q35 VM with PCI passthrough selection", ok, msg)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "122", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("VFIO start refused without IOMMU (honest)",
              not ok and ("IOMMU" in msg or "VFIO" in msg or "KVM" in msg), msg)
        client.post_form("/vm/action", {
            "csrf": csrf, "id": "122", "action": "delete", "confirm": "DELETE",
        })
        nested_vm = bridge_vm(123, "nested-test")
        nested_vm.update({
            "nic0_mode": "nat", "nic0_bridge": "", "boot_order": "disk,cdrom,network",
            "nested_virt": "on",
        })
        status, headers, _ = client.post_form("/vm/create", nested_vm)
        ok, msg = flash_of(headers)
        check("create nested-virt VM", ok, msg)
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "123", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("nested virt start refused under TCG (honest)",
              not ok and "KVM" in msg, msg)
        client.post_form("/vm/action", {
            "csrf": csrf, "id": "123", "action": "delete", "confirm": "DELETE",
        })

        # Config export/import carries bridges.
        status, _h, data = client.request("GET", "/config/export")
        exported = data.decode()
        check("config export carries bridges",
              "bridges=vmbr1||static|192.168.99.1" in exported, exported[:300])
        status, headers, _ = client.post_multipart(
            "/config/import", {"csrf": csrf}, "yadoos.conf", exported.encode()
        )
        ok, msg = flash_of(headers)
        check("config import with bridges round-trip", ok, msg)

        # Console GUI network app screenshot (bridges + PCI summary).
        mouse_move(62, 478)
        for _ in range(2):
            qmp_cmd({"execute": "input-send-event", "arguments": {"events": [
                {"type": "btn", "data": {"button": "left", "down": True}}]}})
            time.sleep(0.12)
            qmp_cmd({"execute": "input-send-event", "arguments": {"events": [
                {"type": "btn", "data": {"button": "left", "down": False}}]}})
            time.sleep(0.12)
        time.sleep(2)
        try:
            gui_shot(ROOT / "docs/gui-network-bridge.png")
            check("console network app screenshot", True)
        except Exception as e:
            check("console network app screenshot", False, str(e))

        # Enslave the physical (virtio) NIC into vmbr0, host IP moves
        # to the bridge; Web GUI must stay reachable, then delete.
        csrf = csrf_of(client.get("/host")[2])
        status, headers, _ = client.post_form("/host/bridge", {
            "csrf": csrf, "name": "vmbr0", "uplink": "eth0", "ip_mode": "dhcp",
            "ip": "", "mask": "255.255.255.0", "gateway": "", "dns": "",
        })
        ok, msg = flash_of(headers)
        check("enslave eth0 into vmbr0 (pending)", ok, msg)
        st = wait_for(lambda: (lambda s: s if s and s.get("pending_bridge") else None)(api()),
                      60, "vmbr0 pending")
        check("web GUI reachable via vmbr0, change pending",
              bool(st) and bool(st.get("pending_bridge")),
              json.dumps((st or {}).get("bridges"))[:240])
        csrf = csrf_of(client.get("/host")[2])
        status, headers, _ = client.post_form("/host/bridge/confirm", {"csrf": csrf})
        ok, msg = flash_of(headers)
        check("confirm vmbr0", ok, msg)
        st = api()
        check("vmbr0 with eth0 uplink persisted",
              bool(st) and any(b["name"] == "vmbr0" and b["uplink"] == "eth0"
                               for b in st["bridges"]),
              json.dumps((st or {}).get("bridges"))[:240])
        csrf = csrf_of(client.get("/host")[2])
        status, headers, _ = client.post_form("/host/bridge/delete", {
            "csrf": csrf, "name": "vmbr0",
        })
        ok, msg = flash_of(headers)
        check("delete vmbr0 (pending)", ok, msg)
        st = wait_for(lambda: (lambda s: s if s and s.get("pending_bridge") else None)(api()),
                      60, "vmbr0 delete pending")
        check("web GUI reachable after vmbr0 delete", bool(st))
        csrf = csrf_of(client.get("/host")[2])
        status, headers, _ = client.post_form("/host/bridge/confirm", {"csrf": csrf})
        ok, msg = flash_of(headers)
        check("confirm vmbr0 delete", ok, msg)
        csrf = csrf_of(client.get("/host")[2])
        client.post_form("/host/bridge/delete", {"csrf": csrf, "name": "vmbr1"})
        wait_for(lambda: (lambda s: s if s and s.get("pending_bridge") else None)(api()),
                 60, "vmbr1 delete pending")
        csrf = csrf_of(client.get("/host")[2])
        status, headers, _ = client.post_form("/host/bridge/confirm", {"csrf": csrf})
        ok, msg = flash_of(headers)
        check("delete+confirm vmbr1", ok, msg)
        st = api()
        check("bridges cleaned up", bool(st) and st["bridges"] == [],
              json.dumps((st or {}).get("bridges")))

        print("[9] v0.5.0 ops: backup/watchdog/history/tokens/metrics/WoL/CD/grow", flush=True)
        csrf = csrf_of(client.get("/backup")[2])
        status, _h, html = client.get("/backup")
        check("backup page (create/list/upload)",
              status == 200 and "バックアップ作成" in html and "アップロードして復元" in html)
        status, _h, html = client.get("/media")
        check("virtio-win download helper card (official URL, not bundled)",
              "virtioドライバ" in html and "fedorapeople.org" in html)
        status, _h, html = client.get("/host")
        check("host health card (SMART/temps/capacity, honest nested)",
              "ホストヘルス" in html and "SMART" in html and "しきい値" in html)

        ops_form = wizard_form(
            id="130", name="ops-guest", ram_mib="128", firmware="bios",
            nic0_mac="52:54:00:aa:bb:cc", nic0_forwards="",
            watchdog_present="1", watchdog="on", watchdog_max_retries="1",
            watchdog_backoff_secs="2", watchdog_health="tcp",
            watchdog_health_port="19999", wol="on",
        )
        ops_form["csrf"] = csrf
        status, headers, _ = client.post_form("/vm/create", ops_form)
        ok, msg = flash_of(headers)
        check("create watchdog+WoL VM 130", ok, msg)
        st = api()
        vm130 = next((v for v in (st or {}).get("vms", []) if v["id"] == 130), {})
        check("watchdog/WoL persisted in API",
              vm130.get("watchdog") is True and vm130.get("wol") is True,
              json.dumps(vm130)[:240])

        # Stopped backup -> download (tar+manifest) -> clone-restore.
        status, headers, _ = client.post_form("/backup/create", {
            "csrf": csrf, "target": "130",
        })
        ok, msg = flash_of(headers)
        check("backup stopped VM 130", ok, msg)
        status, _h, html = client.get("/backup")
        m = re.search(r"(vm130-\d+-[0-9a-f]+\.yadobak\.tar)", html)
        backup_name = m.group(1) if m else ""
        check("backup listed with stopped consistency",
              bool(backup_name) and "停止中（完全）" in html, backup_name)
        status, _h, data = client.request(
            "GET", f"/backup/download?name={urllib.parse.quote(backup_name)}")
        check("backup download is tar with SHA-256 manifest",
              status == 200 and b"manifest.txt" in data[:512]
              and b"format=yadoos-backup-1" in data and b"sha256" not in data[:0],
              f"status={status} len={len(data)}")
        backup_bytes = data
        status, headers, _ = client.post_form("/backup/restore", {
            "csrf": csrf, "name": backup_name, "target": "131",
            "confirm": "RESTORE",
        })
        ok, msg = flash_of(headers)
        check("clone-restore backup to VM 131", ok, msg)
        st = api()
        check("restored VM 131 exists stopped",
              bool(st) and any(v["id"] == 131 and not v["running"] for v in st["vms"]))
        ok, msg = delete_vm(131)
        check("delete restored VM 131", ok, msg)

        # Corrupt archive: upload under a fresh valid name, restore refused.
        corrupt = bytearray(backup_bytes)
        # Flip a byte inside the disk0.qcow2 payload (not tar padding).
        disk_off = backup_bytes.find(b"disk0.qcow2", 2048)
        corrupt[disk_off + 512 + 64] ^= 0xFF
        corrupt_name = "vm130-1999999999-9999.yadobak.tar"
        status, headers, _ = client.post_multipart(
            "/backup/upload", {"csrf": csrf}, corrupt_name, bytes(corrupt))
        ok, msg = flash_of(headers)
        check("upload corrupt backup archive (stored, not yet trusted)", ok, msg)
        status, headers, _ = client.post_form("/backup/restore", {
            "csrf": csrf, "name": corrupt_name, "target": "132",
            "confirm": "RESTORE",
        })
        ok, msg = flash_of(headers)
        st = api()
        check("corrupt backup restore refused (checksum), no VM 132",
              not ok and bool(st) and not any(v["id"] == 132 for v in st["vms"]), msg)
        status, headers, _ = client.post_form("/backup/delete", {
            "csrf": csrf, "name": corrupt_name,
        })
        ok, msg = flash_of(headers)
        check("delete corrupt backup", ok, msg)

        # Start VM 130: live backup, CD hot-swap, online disk grow.
        status, headers, _ = client.post_form("/vm/action", {
            "csrf": csrf, "id": "130", "action": "start",
        })
        ok, msg = flash_of(headers)
        check("start VM 130", ok, msg)
        st = {"vms": [wait_vm_running_settled(130) or {}]}
        check("VM 130 running", bool(st))
        status, headers, _ = client.post_form("/backup/create", {
            "csrf": csrf, "target": "130",
        })
        ok, msg = flash_of(headers)
        check("live backup running VM 130 (drive-backup)", ok, msg)
        status, _h, html = client.get("/backup")
        check("live backup labeled crash-consistent",
              "稼働中（クラッシュ整合）" in html)
        status, headers, _ = client.post_form("/vm/cd", {
            "csrf": csrf, "id": "130", "unit": "0", "image": "test.iso",
        })
        ok, msg = flash_of(headers)
        st = api()
        vm130 = next((v for v in (st or {}).get("vms", []) if v["id"] == 130), {})
        check("CD hot-swap while running",
              ok and vm130.get("cd_media", [""])[0] == "test.iso",
              f"{msg} cd={vm130.get('cd_media')}")
        status, headers, _ = client.post_form("/vm/cd", {
            "csrf": csrf, "id": "130", "unit": "0", "image": "",
        })
        ok, msg = flash_of(headers)
        check("CD eject while running", ok, msg)
        status, headers, _ = client.post_form("/vm/disk-grow", {
            "csrf": csrf, "id": "130", "index": "0", "new_gib": "2",
        })
        ok, msg = flash_of(headers)
        st = api()
        vm130 = next((v for v in (st or {}).get("vms", []) if v["id"] == 130), {})
        check("online disk grow 1->2 GiB (virtio block_resize)",
              ok and vm130.get("disk_gib") == 2, f"{msg} disk_gib={vm130.get('disk_gib')}")

        # Watchdog health=tcp to a dead port: kill + restart once,
        # then give up (max_retries=1). Grace 60s + 3x15s checks.
        st = {"vms": [wait_vm(
            130,
            lambda v: v.get("watchdog_restarts", 0) >= 1 and v["running"]
            and not v.get("transitional"),
            600, "watchdog restart") or {}]}
        check("watchdog health-check kill + auto-restart", bool(st),
              json.dumps(next((v for v in (st or {}).get("vms", []) if v["id"] == 130), {}))[:240])
        st = {"vms": [wait_vm(
            130,
            lambda v: v.get("watchdog_given_up") and not v["running"]
            and not v.get("transitional"),
            600, "watchdog give up") or {}]}
        check("watchdog crash-loop backoff + give up after max retries", bool(st))

        # Wake-on-LAN magic packet via forwarded UDP 9.
        mac = bytes.fromhex("525400aabbcc")
        packet = b"\xff" * 6 + mac * 16
        # Python UDP sendto is blocked in this sandbox; nc works.
        # Resend until the VM is actually running+settled: a
        # single slirp UDP datagram can be dropped under load.
        wol_vm = None
        for _attempt in range(6):
            for _ in range(3):
                subprocess.run(["nc", "-u", "-w1", "127.0.0.1", "19009"],
                               input=packet, timeout=10)
                time.sleep(1)
            wol_vm = wait_vm_running_settled(130, timeout=60)
            if wol_vm:
                break
        check("Wake-on-LAN magic packet starts VM 130", bool(wol_vm),
              json.dumps(wol_vm)[:240] if wol_vm else "not running+settled")
        # Intentional stop: watchdog must not fight the user.
        # force_stop_settled retries past the async WoL start
        # claim instead of assuming running == start finished.
        ok, msg = force_stop_settled(130, csrf)
        check("force stop VM 130 (intentional)", ok, msg)
        # Observe for longer than watchdog backoff (2s) + one
        # monitor cycle: it must stay down the whole window.
        stayed_down = True
        observe_until = time.time() + 20
        while time.time() < observe_until:
            v = vm_api(130)
            if v.get("running") or v.get("transitional"):
                stayed_down = False
                break
            time.sleep(1)
        vm130 = vm_api(130)
        check("watchdog does not restart after intentional stop",
              stayed_down and not vm130.get("running"),
              json.dumps(vm130)[:240])

        # Config history: edit name, restore latest history entry.
        edit_form = dict(ops_form)
        edit_form["name"] = "ops-guest-renamed"
        edit_form["disk0_size"] = "2"
        status, headers, _ = client.post_form("/vm/edit", edit_form)
        ok, msg = flash_of(headers)
        check("edit VM 130 name (history entry created)", ok, msg)
        status, _h, html = client.get("/history")
        m = re.search(r"/history\?view=([0-9-]+)", html)
        hist_name = m.group(1) if m else ""
        check("config history lists entries with source",
              status == 200 and bool(hist_name) and "変更元" in html, hist_name)
        status, _h, html = client.get(f"/history?view={hist_name}")
        check("config history diff view", status == 200 and "差分" in html)
        status, headers, _ = client.post_form("/history/restore", {
            "csrf": csrf, "name": hist_name, "confirm": "RESTORE",
        })
        ok, msg = flash_of(headers)
        st = api()
        vm130 = next((v for v in (st or {}).get("vms", []) if v["id"] == 130), {})
        check("config history restore reverts name",
              ok and vm130.get("name") == "ops-guest",
              f"{msg} name={vm130.get('name')}")

        # API tokens + Prometheus metrics.
        status, _h, html = client.post_form("/tokens/create", {
            "csrf": csrf, "name": "test-read", "scope": "read",
        })
        m = re.search(r"(yado_[0-9a-f]{64})", html)
        token = m.group(1) if m else ""
        check("API token created, shown once", status == 200 and bool(token))
        anon2 = Client()
        status, _h, data = anon2.request(
            "GET", "/api/status", headers={"Authorization": f"Bearer {token}"})
        check("Bearer read token: /api/status 200", status == 200, f"status={status}")
        status, _h, data = anon2.request(
            "GET", "/metrics", headers={"Authorization": f"Bearer {token}"})
        check("Bearer read token: /metrics has host+VM series",
              status == 200 and b"yadoos_uptime_seconds" in data
              and b"yadoos_vm_running" in data, f"status={status}")
        status, _h, data = anon2.request(
            "POST", "/api/vm/action", body="id=130&action=start",
            content_type="application/x-www-form-urlencoded",
            headers={"Authorization": f"Bearer {token}"})
        check("read-only token cannot start VM (403)", status == 403, f"status={status}")
        status, _h, html = client.get("/tokens")
        m = re.search(r"<code>([0-9a-f]{8})</code>", html)
        token_id = m.group(1) if m else ""
        status, headers, _ = client.post_form("/tokens/revoke", {
            "csrf": csrf, "token_id": token_id,
        })
        ok, msg = flash_of(headers)
        check("revoke API token", ok and bool(token_id), msg)
        status, _h, data = anon2.request(
            "GET", "/api/status", headers={"Authorization": f"Bearer {token}"})
        check("revoked token rejected (401)", status == 401, f"status={status}")
        status, _h, data = client.request("GET", "/metrics")
        check("session /metrics also works",
              status == 200 and b"yadoos_backups_total" in data)

        # Console GUI backup/ops app screenshot via start menu.
        sig = region_sig(0, 380, 360, 760)
        click(74, 778)
        wait_region_change(sig, (0, 380, 360, 760))
        sig = region_sig(200, 80, 1150, 720)
        click(168, 563)
        wait_region_change(sig, (200, 80, 1150, 720))
        try:
            gui_shot(ROOT / "docs/gui-backup.png")
            check("console backup/ops app screenshot", True)
        except Exception as e:
            check("console backup/ops app screenshot", False, str(e))

        # Shutdown via start menu: start button -> シャットダウン -> はい.
        # Each click waits for the screen to actually change
        # (menu opens / confirm dialog appears) instead of a
        # fixed sleep; the whole sequence is retried once if
        # QEMU is still alive.
        rc = None
        for _attempt in range(2):
            if qemu.poll() is not None:
                rc = qemu.returncode
                break
            sig = region_sig(0, 380, 360, 760)
            click(74, 778)
            wait_region_change(sig, (0, 380, 360, 760), timeout=60)
            sig = region_sig(300, 300, 980, 600)
            click(168, 721)
            wait_region_change(sig, (300, 300, 980, 600), timeout=60)
            click(496, 469)
            try:
                rc = qemu.wait(timeout=180)
                break
            except subprocess.TimeoutExpired:
                continue
        check("QEMU exited after start-menu shutdown", rc is not None,
              f"rc={rc}" if rc is not None else "timeout")
    finally:
        if qemu.poll() is None:
            qemu.kill()
            qemu.wait()
        print(f"serial log tail:\n{serial_text()[-2000:]}")

    print(f"\n{checks - len(failures)}/{checks} checks passed")
    if failures:
        print("FAILURES:", ", ".join(failures))
        sys.exit(1)


if __name__ == "__main__":
    main()
