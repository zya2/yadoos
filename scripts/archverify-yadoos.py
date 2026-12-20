#!/usr/bin/env python3
"""Real-OS multi-arch verification through the YadoOS Web GUI/API path.

Boots a copy of the YadoOS disk image in outer QEMU (TCG in the
sandbox, so guests are double-TCG and slow), then for each entry in
a JSON spec: uploads the ISO via /iso/upload, creates a VM with the
arch preset via /vm/create, starts it, polls the guest screen
(/api/vm/<id>/screen.bmp) and the guest serial TCP port, optionally
types commands via /vm/text, and records timings + evidence under
build/archverify/yadoos-<arch>.*.

Spec JSON: [{"arch":"aarch64","iso":"path.iso","timeout":900,
             "ram_mib":1024,"cores":1,"type":["root\\n",...],
             "expect_serial":"login","disk_gib":2}, ...]
Usage: archverify-yadoos.py spec.json [image]
"""
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "build" / "archverify"
HTTPS_PORT = 18444
WEB_PORT = 18081
SERIAL_PORT = 19010
TEST_PIN = "424242"


class Client:
    def __init__(self):
        self.cookie = ""
        self.ctx = ssl._create_unverified_context()

    def request(self, method, path, body=None, content_type=None, timeout=300):
        conn = http.client.HTTPSConnection("127.0.0.1", HTTPS_PORT,
                                           timeout=timeout, context=self.ctx)
        headers = {}
        if self.cookie:
            headers["Cookie"] = self.cookie
        if content_type:
            headers["Content-Type"] = content_type
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        if "set-cookie" in out:
            self.cookie = out["set-cookie"].split(";")[0]
        conn.close()
        return resp.status, out, data

    def get(self, path):
        s, h, d = self.request("GET", path)
        return s, h, d.decode("utf-8", "replace")

    def post_form(self, path, fields):
        s, h, d = self.request(
            "POST", path, body=urllib.parse.urlencode(fields),
            content_type="application/x-www-form-urlencoded")
        return s, h, d.decode("utf-8", "replace")

    def upload(self, path, csrf, filename, data):
        boundary = "----archverify-boundary"
        head = (f"--{boundary}\r\nContent-Disposition: form-data; "
                f"name=\"csrf\"\r\n\r\n{csrf}\r\n"
                f"--{boundary}\r\nContent-Disposition: form-data; "
                f"name=\"file\"; filename=\"{filename}\"\r\n"
                "Content-Type: application/octet-stream\r\n\r\n").encode()
        body = head + data + f"\r\n--{boundary}--\r\n".encode()
        s, h, d = self.request(
            "POST", path, body=body, timeout=900,
            content_type=f"multipart/form-data; boundary={boundary}")
        return s, h, d.decode("utf-8", "replace")


def csrf_of(html):
    m = re.search(r'name="csrf" value="([0-9a-f]+)"', html)
    return m.group(1) if m else ""


def flash_of(headers):
    loc = headers.get("location", "")
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
    if "msg" in qs:
        return True, qs["msg"][0]
    if "err" in qs:
        return False, qs["err"][0]
    return False, f"no flash: {loc}"


def inject_test_pin(disk):
    tools = Path.home() / "workspace/.tools-root/usr/bin"
    mcopy = shutil.which("mcopy") or str(tools / "mcopy")
    mtype = shutil.which("mtype") or str(tools / "mtype")
    img = f"{disk}@@1048576"
    entry = subprocess.run(
        [mtype, "-i", img, "::/loader/entries/yadoos-a.conf"],
        check=True, capture_output=True, text=True,
        env={**os.environ, "MTOOLS_SKIP_CHECK": "1"}).stdout
    if "yadoos.testpin=" not in entry:
        entry = entry.rstrip("\n") + f" yadoos.testpin={TEST_PIN}\n"
    tmp = Path(str(disk) + ".entry")
    tmp.write_text(entry)
    subprocess.run([mcopy, "-o", "-i", img, str(tmp),
                    "::/loader/entries/yadoos-a.conf"],
                   check=True, env={**os.environ, "MTOOLS_SKIP_CHECK": "1"})
    tmp.unlink()


def bmp_nonblack(data):
    if not data.startswith(b"BM") or len(data) <= 54:
        return 0
    px = data[54:]
    return sum(1 for i in range(0, len(px) - 2, 3)
               if px[i] > 24 or px[i + 1] > 24 or px[i + 2] > 24)


class SerialTap(threading.Thread):
    """Collect guest serial output via the forwarded TCP port."""

    def __init__(self):
        super().__init__(daemon=True)
        self.buf = bytearray()
        self.stop_flag = False
        self.sock = None

    def run(self):
        while not self.stop_flag:
            try:
                self.sock = socket.create_connection(
                    ("127.0.0.1", SERIAL_PORT), timeout=5)
                self.sock.settimeout(2)
                while not self.stop_flag:
                    try:
                        chunk = self.sock.recv(4096)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    self.buf += chunk
            except OSError:
                time.sleep(2)
            finally:
                if self.sock:
                    try:
                        self.sock.close()
                    except OSError:
                        pass
                    self.sock = None

    def text(self):
        return bytes(self.buf).decode("utf-8", "replace")

    def send(self, data):
        if self.sock:
            try:
                self.sock.sendall(data.encode())
                return True
            except OSError:
                return False
        return False


def main():
    spec = json.loads(Path(sys.argv[1]).read_text())
    image = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "build/yadoos-v0.10.0.img"
    OUT.mkdir(parents=True, exist_ok=True)
    ovmf_dirs = [Path("/usr/share/OVMF"),
                 Path.home() / "workspace/.tools-root/usr/share/OVMF"]
    ovmf_code = next(d / "OVMF_CODE_4M.fd" for d in ovmf_dirs
                     if (d / "OVMF_CODE_4M.fd").exists())
    work = Path(tempfile.mkdtemp(prefix="archverify-", dir=ROOT / "build"))
    disk = work / "disk.img"
    subprocess.run(["cp", "--sparse=always", str(image), str(disk)], check=True)
    inject_test_pin(disk)
    vars_file = work / "OVMF_VARS.fd"
    shutil.copy2(ovmf_code.parent / "OVMF_VARS_4M.fd", vars_file)
    serial_log = work / "serial.log"
    qemu_bin = shutil.which("qemu-system-x86_64") or str(
        Path.home() / "workspace/.tools-bin/qemu-system-x86_64")
    qemu = subprocess.Popen(
        [qemu_bin, "-machine", "pc", "-cpu", "qemu64,-svm",
         "-m", "3072", "-smp", "4",
         "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
         "-drive", f"if=pflash,format=raw,file={vars_file}",
         "-drive", f"file={disk},format=raw,if=virtio",
         "-netdev", f"user,id=net0,hostfwd=tcp::{HTTPS_PORT}-:8443,"
                    f"hostfwd=tcp::{WEB_PORT}-:8080,"
                    f"hostfwd=tcp::{SERIAL_PORT}-:{SERIAL_PORT}",
         "-device", "virtio-net-pci,netdev=net0",
         "-device", "virtio-rng-pci", "-vga", "std",
         "-serial", f"file:{serial_log}",
         "-display", "none"],
        stdout=subprocess.DEVNULL,
        stderr=open(work / "qemu-stderr.log", "wb"),
        env={**os.environ, "QEMU_MODULE_DIR": str(
            Path.home() / "workspace/.tools-root/usr/lib/x86_64-linux-gnu/qemu")})
    print(f"outer YadoOS work={work}", flush=True)
    client = Client()
    results = []

    def login():
        s, _h, _b = client.post_form("/login", {"pin": TEST_PIN})
        return s == 303 and bool(client.cookie)

    def api():
        s, _h, d = client.request("GET", "/api/status")
        return json.loads(d.decode()) if s == 200 else None

    try:
        t0 = time.time()
        while time.time() - t0 < 600:
            if serial_log.exists() and "ready: web GUI" in serial_log.read_text(errors="replace"):
                break
            time.sleep(2)
        ok = False
        for _ in range(60):
            try:
                if login():
                    ok = True
                    break
            except Exception:
                pass
            time.sleep(2)
        print(f"YadoOS boot+login ok={ok} in {time.time()-t0:.0f}s", flush=True)
        if not ok:
            print(serial_log.read_text(errors="replace")[-3000:])
            return 1
        csrf = csrf_of(client.get("/create")[2])
        vm_id = 201
        for entry in spec:
            arch = entry["arch"]
            iso = Path(entry["iso"]) if entry.get("iso") else None
            timeout = entry.get("timeout", 900)
            print(f"== {arch} iso={iso.name if iso else '-'}", flush=True)
            r = {"arch": arch, "iso": iso.name if iso else ""}
            if iso:
                r["iso_bytes"] = iso.stat().st_size
                data = iso.read_bytes()
                r["iso_sha256"] = hashlib.sha256(data).hexdigest()
                t = time.time()
                s, h, _b = client.upload("/iso/upload", csrf, iso.name, data)
                ok, msg = flash_of(h)
                r["upload_s"] = round(time.time() - t, 1)
                r["upload_ok"] = ok
                print(f"  upload ok={ok} {msg} {r['upload_s']}s", flush=True)
            for key in ("kernel", "initrd"):
                if entry.get(key):
                    kf = Path(entry[key])
                    t = time.time()
                    s, h, _b = client.upload("/media/upload", csrf, kf.name,
                                             kf.read_bytes())
                    ok, msg = flash_of(h)
                    r[key + "_upload_ok"] = ok
                    r[key + "_upload_s"] = round(time.time() - t, 1)
                    print(f"  {key} upload ok={ok} {msg}", flush=True)
            form = {
                "csrf": csrf, "id": str(vm_id), "name": f"arch-{arch}",
                "guest_os": entry.get("guest_os", "linux"), "arch": arch,
                "sockets": "1", "cores": str(entry.get("cores", 1)),
                "threads": "1", "cpu_model": "auto",
                "ram_mib": str(entry.get("ram_mib", 1024)),
                "disk0_enabled": "on",
                "disk0_size": str(entry.get("disk_gib", 2)),
                "disk0_bus": "virtio", "disk0_cache": "writeback",
                "boot_disk": "0", "cd0_iso": iso.name if iso else "", "cd1_iso": "",
                "nic0_enabled": "on", "nic0_model": "virtio",
                "nic0_mac": "", "nic0_connected": "on", "nic0_forwards": "",
                "video": "std", "vram_mib": "32", "vnc_enabled": "on",
                "sound": "none", "usb": "none", "rtc_base": "utc",
                "firmware": "bios",
                "boot_order": entry.get("boot_order", "cdrom,disk,network"),
                "serial0_enabled": "on", "serial0_backend": "tcp-listen",
                "serial0_target": f"0.0.0.0:{SERIAL_PORT}",
                "kernel": Path(entry["kernel"]).name if entry.get("kernel") else "",
                "initrd": Path(entry["initrd"]).name if entry.get("initrd") else "",
                "kernel_append": entry.get("kernel_append", ""),
            }
            form.update(entry.get("form", {}))
            s, h, _b = client.post_form("/vm/create", form)
            ok, msg = flash_of(h)
            r["create_ok"] = ok
            r["create_msg"] = msg
            print(f"  create ok={ok} {msg}", flush=True)
            if not ok:
                results.append(r)
                vm_id += 1
                continue
            tap = SerialTap()
            tap.start()
            t_start = time.time()
            s, h, _b = client.post_form("/vm/action", {
                "csrf": csrf, "id": str(vm_id), "action": "start"})
            ok, msg = flash_of(h)
            r["start_ok"] = ok
            r["start_msg"] = msg
            print(f"  start ok={ok} {msg}", flush=True)
            expect = entry.get("expect_serial", "")
            typed = False
            schedule = list(entry.get("type_schedule", []))
            shot_at = None
            last_shot_hash = ""
            stable_since = None
            deadline = t_start + timeout
            while time.time() < deadline:
                time.sleep(10)
                st = api()
                vm = next((v for v in (st or {}).get("vms", [])
                           if v["id"] == vm_id), None)
                if vm and not vm["running"]:
                    r["guest_exited_s"] = round(time.time() - t_start, 1)
                    print(f"  guest exited after {r['guest_exited_s']}s", flush=True)
                    break
                s, _h, bmp = client.request(
                    "GET", f"/api/vm/{vm_id}/screen.bmp")
                nb = bmp_nonblack(bmp) if s == 200 else 0
                hsh = hashlib.sha256(bmp).hexdigest()[:12] if s == 200 else ""
                elapsed = time.time() - t_start
                print(f"  t={elapsed:.0f}s screen={s} nonblack={nb} "
                      f"hash={hsh} serial={len(tap.buf)}B", flush=True)
                if s == 200 and nb > 200:
                    (OUT / f"yadoos-{arch}.bmp").write_bytes(bmp)
                    if hsh != last_shot_hash:
                        last_shot_hash = hsh
                        stable_since = time.time()
                        shot_at = elapsed
                while schedule and elapsed >= schedule[0][0]:
                    _at, cmd = schedule.pop(0)
                    if entry.get("type_via") == "serial":
                        tap.send(cmd)
                    else:
                        client.post_form("/vm/text", {
                            "csrf": csrf, "id": str(vm_id), "text": cmd})
                    print(f"  scheduled type {cmd!r} at {elapsed:.0f}s",
                          flush=True)
                if expect and expect in tap.text():
                    r["expect_serial_at_s"] = round(elapsed, 1)
                    print(f"  serial expect {expect!r} at {elapsed:.0f}s", flush=True)
                    break
                # Type commands once the screen has been stable a
                # while (login prompt likely) or serial shows login.
                if entry.get("type") and not typed and (
                        "login" in tap.text().lower()
                        or (stable_since and time.time() - stable_since > 60
                            and elapsed > 120)):
                    for cmd in entry["type"]:
                        if entry.get("type_via") == "serial":
                            tap.send(cmd)
                        else:
                            client.post_form("/vm/text", {
                                "csrf": csrf, "id": str(vm_id),
                                "text": cmd})
                        time.sleep(5)
                    typed = True
                    r["typed_at_s"] = round(time.time() - t_start, 1)
                    print(f"  typed commands at {r['typed_at_s']}s", flush=True)
                    # Give the shell time to answer, then finish.
                    time.sleep(entry.get("after_type_wait", 120))
                    s, _h, bmp = client.request(
                        "GET", f"/api/vm/{vm_id}/screen.bmp")
                    if s == 200:
                        (OUT / f"yadoos-{arch}.bmp").write_bytes(bmp)
                    break
            r["elapsed_s"] = round(time.time() - t_start, 1)
            r["screen_stable_at_s"] = round(shot_at, 1) if shot_at else None
            (OUT / f"yadoos-{arch}.serial.log").write_text(tap.text())
            tap.stop_flag = True
            client.post_form("/vm/action", {
                "csrf": csrf, "id": str(vm_id), "action": "force"})
            time.sleep(3)
            client.post_form("/vm/action", {
                "csrf": csrf, "id": str(vm_id), "action": "delete",
                "confirm": "DELETE"})
            if iso:
                client.post_form("/iso/delete", {"csrf": csrf, "name": iso.name})
            results.append(r)
            vm_id += 1
            print(f"  done {json.dumps(r, ensure_ascii=False)}", flush=True)
    finally:
        (OUT / "yadoos-results.json").write_text(
            json.dumps(results, indent=2, ensure_ascii=False))
        (OUT / "yadoos-host-serial.log").write_text(
            serial_log.read_text(errors="replace") if serial_log.exists() else "")
        qemu.terminate()
        try:
            qemu.wait(timeout=10)
        except subprocess.TimeoutExpired:
            qemu.kill()
    print(json.dumps(results, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
