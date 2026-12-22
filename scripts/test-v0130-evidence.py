#!/usr/bin/env python3
"""v0.13.0 new-feature evidence: two YadoOS hosts in nested QEMU.

Host A gets two extra virtual disks -> btrfs mirror pool -> VM 101
placed on the pool, QXL+SPICE enabled. SPICE is proven through the
authenticated WebSocket proxy (spice-html5 assets + REDQ link +
RSA ticket auth with the VM password). Then VM 101 is live-migrated
to host B (disk transfer included, no shared storage) while running,
and a second VM is replicated to B and booted there.

Hosts reach each other through QEMU user-net hostfwd: peer address
10.0.2.2:<other host's forwarded HTTPS port>; the migration stream
port is forwarded the same way. This exercises the real peer
protocol, TLS pinning, prepare/incoming and QMP migrate blk=true.

Usage: python3 scripts/test-v0130-evidence.py [image]
"""
import hashlib
import http.client
import importlib.util
import io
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
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "test_yadoos", Path(__file__).resolve().parent / "test-yadoos.py")
T = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(T)
check, csrf_of, find_qemu, flash_of, wait_for = (
    T.check, T.csrf_of, T.find_qemu, T.flash_of, T.wait_for)
ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"


class Client:
    def __init__(self, https_port, web_port):
        self.https_port = https_port
        self.web_port = web_port
        self.cookie = ""
        self.ctx = ssl._create_unverified_context()

    def request(self, method, path, body=None, content_type=None, headers=None):
        conn = http.client.HTTPSConnection(
            "127.0.0.1", self.https_port, timeout=300, context=self.ctx)
        headers = dict(headers or {})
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
        status, headers, data = self.request("GET", path)
        return status, headers, data.decode("utf-8", "replace")

    def post_form(self, path, fields):
        body = urllib.parse.urlencode(fields)
        status, headers, data = self.request(
            "POST", path, body=body,
            content_type="application/x-www-form-urlencoded")
        return status, headers, data.decode("utf-8", "replace")


class Host:
    def __init__(self, name, image, work, ovmf_code, https_port, web_port,
                 extra_disks=0, ram="4096", forward_incoming=False):
        self.name = name
        self.https_port = https_port
        self.web_port = web_port
        self.client = Client(https_port, web_port)
        self.disk = work / f"{name}.img"
        subprocess.run(["cp", "--sparse=always", str(image), str(self.disk)],
                       check=True)
        T.inject_test_pin(self.disk)
        self.vars_file = work / f"{name}-vars.fd"
        shutil.copy2(ovmf_code.parent / "OVMF_VARS_4M.fd", self.vars_file)
        self.serial_log = work / f"{name}-serial.log"
        args = [
            find_qemu(), "-machine", "pc", "-cpu", "qemu64,-svm",
            "-m", ram, "-smp", "2",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={self.vars_file}",
            "-drive", f"file={self.disk},format=raw,if=virtio",
        ]
        for i in range(extra_disks):
            p = work / f"{name}-pool{i}.img"
            with open(p, "wb") as f:
                f.truncate(1024 * 1024 * 1024)
            args += ["-drive", f"file={p},format=raw,if=virtio"]
        # Migration incoming for VM 101 (14401) forwarded on the
        # destination host only (both hosts forwarding the same
        # host port would collide).
        incoming = (",hostfwd=tcp::14401-:14401,hostfwd=tcp::15401-:15401" if forward_incoming else "")
        args += [
            "-netdev",
            f"user,id=net0,hostfwd=tcp::{https_port}-:8443,"
            f"hostfwd=tcp::{web_port}-:8080{incoming}",
            "-device", "virtio-net-pci,netdev=net0",
            "-device", "virtio-rng-pci", "-vga", "std",
            "-device", "qemu-xhci,id=xhci",
            "-device", "usb-tablet,bus=xhci.0",
            "-device", "usb-kbd,bus=xhci.0",
            "-serial", f"file:{self.serial_log}", "-display", "none",
        ]
        self.qemu = subprocess.Popen(
            args, stdout=subprocess.DEVNULL,
            stderr=open(work / f"{name}-qemu-stderr.log", "wb"),
            env={**os.environ,
                 "QEMU_MODULE_DIR": str(
                     Path.home() / "workspace/.tools-root/usr/lib/x86_64-linux-gnu/qemu")})

    def serial_text(self):
        return (self.serial_log.read_text(errors="replace")
                if self.serial_log.exists() else "")

    def login(self):
        status, _h, _b = self.client.post_form("/login", {"pin": T.TEST_PIN})
        return status == 303 and bool(self.client.cookie)

    def wait_ready(self):
        ok = bool(wait_for(lambda: "ready: web GUI" in self.serial_text(),
                           300, f"{self.name} boot"))
        return ok and bool(wait_for(self.login, 120, f"{self.name} login"))

    def api(self):
        status, _h, data = self.client.request("GET", "/api/status")
        return json.loads(data.decode()) if status == 200 else None

    def vm_api(self, vid):
        st = self.api()
        return next((v for v in (st or {}).get("vms", []) if v["id"] == vid), {})

    def csrf(self):
        return csrf_of(self.client.get("/host")[2])

    def make_token(self):
        _s, _h, html = self.client.post_form(
            "/tokens/create",
            {"csrf": self.csrf(), "name": "peer", "scope": "rw"})
        m = re.search(r"font-size:15px\">([^<]+)</code>", html)
        return m.group(1) if m else ""

    def shutdown(self):
        try:
            self.client.post_form("/host/power", {
                "csrf": self.csrf(), "action": "shutdown", "confirm": "POWER"})
            self.qemu.wait(timeout=180)
            return True
        except Exception:
            if self.qemu.poll() is None:
                self.qemu.kill()
                self.qemu.wait()
            return False


def wizard(csrf, vid, name, **over):
    form = {
        "csrf": csrf, "wizard": "1", "wizard_preset": "linux",
        "wizard_media_kind": "none", "slug": "",
        "id": str(vid), "name": name, "guest_os": "linux",
        "sockets": "1", "cores": "1", "threads": "1",
        "cpu_model": "qemu64", "ram_mib": "256", "balloon": "on",
        "disk0_enabled": "on", "disk0_size": "1",
        "disk0_bus": "virtio", "disk0_cache": "writeback",
        "disk0_discard": "on", "disk0_source": "",
        "disk0_source_mode": "copy", "boot_disk": "0",
        "cd0_iso": "", "cd1_iso": "",
        "nic0_enabled": "on", "nic0_model": "virtio",
        "nic0_mac": "", "nic0_connected": "on", "nic0_forwards": "",
        "video": "std", "vram_mib": "16", "vnc_enabled": "on",
        "sound": "none", "usb": "xhci", "rtc_base": "utc",
        "firmware": "bios", "boot_order": "disk,cdrom,network",
    }
    form.update(over)
    return form


def save_shot(host, vid, name, settle=15):
    deadline = time.time() + settle + 120
    best = b""
    while time.time() < deadline:
        status, _h, data = host.client.request(
            "GET", f"/api/vm/{vid}/screen.bmp")
        if status == 200 and len(data) > len(best):
            best = data
        if len(best) > 20000 and time.time() > deadline - 120:
            break
        time.sleep(3)
    if not best.startswith(b"BM"):
        return False, f"no BMP ({len(best)} bytes)"
    from PIL import Image
    img = Image.open(io.BytesIO(best)).convert("RGB")
    colors = len(img.getcolors(maxcolors=1000000) or [])
    out = DOCS / name
    img.save(out)
    return colors >= 2, f"{out.name} {img.width}x{img.height} colors={colors}"


def start_vm(host, vid, timeout=300):
    _s, headers, _b = host.client.post_form(
        "/vm/action", {"csrf": host.csrf(), "id": str(vid), "action": "start"})
    ok, msg = flash_of(headers)
    if not ok:
        return False, msg
    v = wait_for(
        lambda: (host.vm_api(vid)
                 if host.vm_api(vid).get("running")
                 and not host.vm_api(vid).get("transitional") else None),
        timeout, f"VM {vid} running on {host.name}")
    return bool(v), msg


def stop_vm(host, vid):
    for _ in range(10):
        _s, headers, _b = host.client.post_form(
            "/vm/action", {"csrf": host.csrf(), "id": str(vid), "action": "force"})
        ok, _msg = flash_of(headers)
        if ok:
            break
        time.sleep(3)
    return bool(wait_for(
        lambda: (host.vm_api(vid)
                 if host.vm_api(vid) and not host.vm_api(vid).get("running")
                 and not host.vm_api(vid).get("transitional") else None),
        180, f"VM {vid} stopped on {host.name}"))


# --- SPICE over the authenticated WebSocket proxy -------------------

def ws_connect(host, path):
    ctx = ssl._create_unverified_context()
    raw = socket.create_connection(("127.0.0.1", host.https_port), timeout=30)
    s = ctx.wrap_socket(raw, server_hostname="127.0.0.1")
    key = "dGhlIHNhbXBsZSBub25jZQ=="
    req = (
        f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{host.https_port}\r\n"
        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Protocol: binary\r\n"
        f"Cookie: {host.client.cookie}\r\n\r\n")
    s.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            raise ConnectionError("ws handshake eof")
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    return s, head.decode("utf-8", "replace"), rest


def ws_send(s, payload):
    mask = os.urandom(4)
    n = len(payload)
    if n < 126:
        hdr = bytes([0x82, 0x80 | n])
    elif n <= 0xFFFF:
        hdr = bytes([0x82, 0x80 | 126]) + struct.pack(">H", n)
    else:
        hdr = bytes([0x82, 0x80 | 127]) + struct.pack(">Q", n)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    s.sendall(hdr + mask + masked)


class WsReader:
    def __init__(self, s, rest):
        self.s = s
        self.buf = rest
        self.plain = b""

    def _fill(self, n):
        while len(self.buf) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise ConnectionError("ws eof")
            self.buf += chunk

    def read_exact(self, n):
        while len(self.plain) < n:
            self._fill(2)
            b0, b1 = self.buf[0], self.buf[1]
            pos = 2
            ln = b1 & 0x7F
            if ln == 126:
                self._fill(pos + 2)
                ln = struct.unpack(">H", self.buf[pos:pos + 2])[0]
                pos += 2
            elif ln == 127:
                self._fill(pos + 8)
                ln = struct.unpack(">Q", self.buf[pos:pos + 8])[0]
                pos += 8
            if b1 & 0x80:
                self._fill(pos + 4)
                pos += 4
            self._fill(pos + ln)
            payload = self.buf[pos:pos + ln]
            self.buf = self.buf[pos + ln:]
            if (b0 & 0x0F) in (1, 2, 0):
                self.plain += payload
        out, self.plain = self.plain[:n], self.plain[n:]
        return out


def parse_rsa_pubkey(der):
    def read_len(b, i):
        ln = b[i]
        i += 1
        if ln & 0x80:
            k = ln & 0x7F
            ln = int.from_bytes(b[i:i + k], "big")
            i += k
        return ln, i

    def read_tlv(b, i):
        tag = b[i]
        i += 1
        ln, i = read_len(b, i)
        return tag, b[i:i + ln], i + ln

    _t, body, _i = read_tlv(der, 0)
    _t, _alg, i = read_tlv(body, 0)
    _t, bits, _i = read_tlv(body, i)
    _t, rsaseq, _i = read_tlv(bits[1:], 0)
    _t, n, i = read_tlv(rsaseq, 0)
    _t, e, _i = read_tlv(rsaseq, i)
    return int.from_bytes(n, "big"), int.from_bytes(e, "big")


def spice_auth(host, vid, password):
    """REDQ link + RSA-OAEP ticket through spice.ws; returns code."""
    csrf = host.csrf()
    s, head, rest = ws_connect(
        host, f"/api/vm/{vid}/spice.ws?csrf={csrf}")
    try:
        if "101" not in head.splitlines()[0]:
            return -1, head.splitlines()[0]
        if "sec-websocket-protocol: binary" not in head.lower():
            return -2, "binary subprotocol not echoed"
        r = WsReader(s, rest)
        caps = struct.pack("<I", (1 << 0) | (1 << 1))
        mess = struct.pack("<IBBIII", 0, 1, 0, 1, 0, 18) + caps
        ws_send(s, b"REDQ" + struct.pack("<III", 2, 2, len(mess)) + mess)
        rhdr = r.read_exact(16)
        magic = rhdr[:4]
        major, minor, size = struct.unpack("<III", rhdr[4:])
        reply = r.read_exact(size)
        err = struct.unpack("<I", reply[:4])[0]
        pubkey = reply[4:4 + 162]
        n, e = parse_rsa_pubkey(pubkey)
        k = (n.bit_length() + 7) // 8
        hlen = 20
        msg = password.encode() + b"\x00"
        lhash = hashlib.sha1(b"").digest()
        ps = b"\x00" * (k - len(msg) - 2 * hlen - 2)
        db = lhash + ps + b"\x01" + msg
        seed = os.urandom(hlen)

        def mgf1(seed_bytes, ln):
            out = b""
            for c in range((ln + hlen - 1) // hlen):
                out += hashlib.sha1(
                    seed_bytes + struct.pack(">I", c)).digest()
            return out[:ln]

        masked_db = bytes(a ^ b for a, b in zip(db, mgf1(seed, k - hlen - 1)))
        masked_seed = bytes(a ^ b for a, b in zip(seed, mgf1(masked_db, hlen)))
        em = b"\x00" + masked_seed + masked_db
        cipher = pow(int.from_bytes(em, "big"), e, n).to_bytes(k, "big")
        ws_send(s, struct.pack("<I", 1) + cipher)
        code = struct.unpack("<I", r.read_exact(4))[0]
        return code, (f"magic={magic!r} ver={major}.{minor} "
                      f"link_err={err} auth_code={code}")
    finally:
        s.close()


def main():
    image = (Path(sys.argv[1]) if len(sys.argv) > 1
             else ROOT / "build/yadoos-v0.13.0.img")
    assert image.exists(), image
    ovmf_dirs = [Path("/usr/share/OVMF"),
                 Path.home() / "workspace/.tools-root/usr/share/OVMF"]
    ovmf_code = next(d / "OVMF_CODE_4M.fd" for d in ovmf_dirs
                     if (d / "OVMF_CODE_4M.fd").exists())
    work = Path(tempfile.mkdtemp(prefix="yado-v0130-", dir=ROOT / "build"))
    print(f"v0.13.0 evidence: image={image} work={work}", flush=True)
    evidence = []
    a = Host("hosta", image, work, ovmf_code, 18443, 18080, extra_disks=3)
    b = Host("hostb", image, work, ovmf_code, 28443, 28080, forward_incoming=True)
    try:
        check("host A boots v0.13.0", a.wait_ready()
              and (a.api() or {}).get("version") == "0.13.0")
        check("host B boots v0.13.0", b.wait_ready()
              and (b.api() or {}).get("version") == "0.13.0")

        # Peer registration both ways (rw tokens).
        token_a = a.make_token()
        token_b = b.make_token()
        check("rw tokens issued", bool(token_a) and bool(token_b))
        _s, headers, _x = a.client.post_form("/peers/add", {
            "csrf": a.csrf(), "peer_id": "hostb", "peer_name": "ホストB",
            "peer_address": "10.0.2.2:28443", "peer_token": token_b})
        ok, msg = flash_of(headers)
        check("A registers peer B", ok, msg)
        _s, headers, _x = b.client.post_form("/peers/add", {
            "csrf": b.csrf(), "peer_id": "hosta", "peer_name": "ホストA",
            "peer_address": "10.0.2.2:18443", "peer_token": token_a})
        ok, msg = flash_of(headers)
        check("B registers peer A", ok, msg)
        _s, headers, _x = a.client.post_form("/peers/check", {
            "csrf": a.csrf(), "peer_id": "hostb"})
        ok, msg = flash_of(headers)
        check("A peer check (TLS pin + status)", ok, msg)
        evidence.append(f"peer check: {msg}")

        # Storage pool: mirror of two extra disks on A.
        pools = a.client.get("/pools")[2]
        members = re.findall(r'name="member_([a-z0-9]+)"', pools)
        members = sorted(set(members))
        check("pool candidate disks listed", len(members) >= 2,
              ",".join(members))
        form = {"csrf": a.csrf(), "pool_id": "pool1",
                "pool_name": "テストミラー", "pool_kind": "mirror",
                "confirm": "FORMAT pool1"}
        for m in members[:2]:
            form[f"member_{m}"] = "on"
        _s, headers, _x = a.client.post_form("/pools/create", form)
        ok, msg = flash_of(headers)
        check("mirror pool created (2 disks)", ok, msg)
        evidence.append(f"pool create: {msg} members={members[:2]}")
        pools = a.client.get("/pools")[2]
        check("pool listed mounted with capacity",
              "pool1" in pools and "mirror" in pools
              and "マウント中" in pools)
        # Capacity add: third disk into the mirror (raid1 rebalance).
        if len(members) >= 3:
            _s, headers, _x = a.client.post_form("/pools/add", {
                "csrf": a.csrf(), "pool_id": "pool1",
                f"member_{members[2]}": "on", "confirm": "FORMAT pool1"})
            ok, msg = flash_of(headers)
            check("pool device add (capacity/mirror)", ok, msg)
            evidence.append(f"pool add: {msg}")

        # VM 101 on the pool, QXL + SPICE.
        _s, headers, _x = a.client.post_form("/vm/create", wizard(
            a.csrf(), 101, "pool-spice-guest", video="qxl",
            pool="pool1", spice_present="1", spice_enabled="on",
            spice_password="SpicePass123"))
        ok, msg = flash_of(headers)
        check("create VM 101 on pool1 with QXL+SPICE", ok, msg)
        v = a.vm_api(101)
        check("VM101 pool/spice in API",
              v.get("pool") == "pool1" and v.get("spice_enabled") is True,
              json.dumps(v)[:240])
        ok, msg = start_vm(a, 101)
        check("VM 101 starts from pool disk", ok, msg)
        time.sleep(15)
        ok, detail = save_shot(a, 101, "v0130-pool-spice-vm.png")
        check("VM 101 screen (QXL)", ok, detail)
        evidence.append(f"pool vm screen: {detail}")

        # SPICE evidence: page, assets, WS REDQ auth right/wrong.
        page = a.client.get("/vm/spice?id=101")[2]
        check("spice page served (spice-html5 entry)",
              "SpiceMainConn" in page and "spice.ws" in page)
        status, _h, data = a.client.request(
            "GET", "/spice-html5/src/main.js")
        check("spice-html5 assets bundled", status == 200
              and len(data) > 1000, f"status={status} bytes={len(data)}")
        code, detail = spice_auth(a, 101, "SpicePass123")
        check("SPICE WS auth with VM password", code == 0, detail)
        evidence.append(f"spice auth ok: {detail}")
        code, detail = spice_auth(a, 101, "WrongPass999")
        check("SPICE WS auth rejects wrong password", code != 0, detail)
        evidence.append(f"spice auth wrong: {detail}")

        # Live migration A -> B while VM 101 runs.
        _s, headers, _x = a.client.post_form("/migrate/start", {
            "csrf": a.csrf(), "id": "101", "peer_id": "hostb"})
        ok, msg = flash_of(headers)
        check("migration started", ok, msg)
        evidence.append(f"migrate start: {msg}")

        def migrated():
            va, vb = a.vm_api(101), b.vm_api(101)
            if (vb.get("running") and not vb.get("transitional")
                    and va and not va.get("running")
                    and bool(va.get("migrated_to"))):
                return (va, vb)
            return None

        got = wait_for(migrated, 900, "VM101 migrated A->B")
        check("live migration completes, guest running on B", bool(got),
              f"A={json.dumps(a.vm_api(101))[:200]} "
              f"B={json.dumps(b.vm_api(101))[:200]}")
        peers = a.client.get("/peers")[2]
        m = re.search(r"移行ジョブ.*?</div>", peers, re.S)
        evidence.append("migrate job: "
                        + (re.sub(r"<[^>]+>", " ", m.group(0)) if m else "?"))
        time.sleep(10)
        ok, detail = save_shot(b, 101, "v0130-migrated-vm.png")
        check("migrated guest screen on B (continuity)", ok, detail)
        evidence.append(f"migrated screen: {detail}")
        check("stop migrated VM on B", stop_vm(b, 101))

        # Replication: VM 102 on A -> replica on B -> boot on B.
        _s, headers, _x = a.client.post_form("/vm/create", wizard(
            a.csrf(), 102, "replica-guest"))
        ok, msg = flash_of(headers)
        check("create VM 102 (replication source)", ok, msg)
        _s, headers, _x = a.client.post_form("/replica/add", {
            "csrf": a.csrf(), "id": "102", "peer_id": "hostb",
            "interval_hours": "24"})
        ok, msg = flash_of(headers)
        check("replica schedule added", ok, msg)
        _s, headers, _x = a.client.post_form("/replica/now", {
            "csrf": a.csrf(), "id": "102", "peer_id": "hostb"})
        ok, msg = flash_of(headers)
        check("replica now started", ok, msg)
        got = wait_for(
            lambda: (b.vm_api(102)
                     if b.vm_api(102) and not b.vm_api(102).get("running")
                     else None),
            900, "replica VM102 restored on B")
        check("replica restored stopped on B", bool(got),
              json.dumps(b.vm_api(102))[:200])
        ok, msg = start_vm(b, 102)
        check("replica boots on B (failover)", ok, msg)
        time.sleep(15)
        ok, detail = save_shot(b, 102, "v0130-replica-vm.png")
        check("replica screen on B", ok, detail)
        evidence.append(f"replica screen: {detail}")
        check("stop replica VM on B", stop_vm(b, 102))

        # Config export must not leak peer tokens / spice password.
        status, _h, data = a.client.request("GET", "/config/export")
        text = data.decode("utf-8", "replace")
        check("config export strips secrets, keeps pool/peer defs",
              status == 200 and token_b not in text
              and "SpicePass123" not in text
              and "pools=" in text and "pool1" in text
              and "peers=" in text,
              f"status={status} bytes={len(data)}")

        check("host A shutdown", a.shutdown())
        check("host B shutdown", b.shutdown())
    finally:
        for h in (a, b):
            if h.qemu.poll() is None:
                h.qemu.kill()
                h.qemu.wait()
        (DOCS / "v0130-evidence.txt").write_text(
            "\n".join(evidence)
            + "\n--- host A serial tail ---\n" + a.serial_text()[-4000:]
            + "\n--- host B serial tail ---\n" + b.serial_text()[-4000:])
    print(f"\n{T.checks - len(T.failures)}/{T.checks} checks passed")
    if T.failures:
        print("FAILURES:", ", ".join(T.failures))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
