#!/usr/bin/env python3
"""v0.12.0 new-feature evidence in nested QEMU (one YadoOS boot).

Checks, via the Web GUI/API of a booted YadoOS image:
  setup progress, diagnostic bundle generation+download,
  notification test to a local webhook receiver (host 10.0.2.2),
  resource-history JSON, per-VM firewall rule save+apply message,
  MSX (bundled C-BIOS) boot screen, PC-98 (DOSBox-X) boot screen,
  X68000 no-ROM error, Secure Boot + TPM 2.0 VM boot screen and
  NVRAM/TPM state on the VM page.
Guest screenshots (BMP API -> PNG) and text evidence land in docs/.

Usage: python3 scripts/test-v0120-evidence.py [image]
"""
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "test_yadoos", Path(__file__).resolve().parent / "test-yadoos.py")
T = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(T)
Client, check, csrf_of, find_qemu, flash_of, wait_for = (
    T.Client, T.check, T.csrf_of, T.find_qemu, T.flash_of, T.wait_for)
ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
HTTPS_PORT, WEB_PORT = T.HTTPS_PORT, T.WEB_PORT
HOOK_PORT = 18099

received = []


class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        received.append((self.path, dict(self.headers), body))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


def wizard(csrf, vid, name, preset, **over):
    form = {
        "csrf": csrf, "wizard": "1", "wizard_preset": preset,
        "wizard_media_kind": "none", "slug": "",
        "id": str(vid), "name": name, "guest_os": preset,
        "sockets": "1", "cores": "1", "threads": "1",
        "cpu_model": "qemu64", "ram_mib": "512", "balloon": "on",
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


def main():
    import sys
    image = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build/yadoos-v0.12.0.img"
    assert image.exists(), image
    hook = HTTPServer(("0.0.0.0", HOOK_PORT), Hook)
    threading.Thread(target=hook.serve_forever, daemon=True).start()
    ovmf_dirs = [Path("/usr/share/OVMF"),
                 Path.home() / "workspace/.tools-root/usr/share/OVMF"]
    ovmf_code = next(d / "OVMF_CODE_4M.fd" for d in ovmf_dirs
                     if (d / "OVMF_CODE_4M.fd").exists())
    work = Path(tempfile.mkdtemp(prefix="yado-v0120-", dir=ROOT / "build"))
    disk = work / "disk.img"
    subprocess.run(["cp", "--sparse=always", str(image), str(disk)], check=True)
    T.inject_test_pin(disk)
    vars_file = work / "OVMF_VARS.fd"
    shutil.copy2(ovmf_code.parent / "OVMF_VARS_4M.fd", vars_file)
    serial_log = work / "serial.log"
    qemu = subprocess.Popen(
        [find_qemu(), "-machine", "pc", "-cpu", "qemu64,-svm",
         "-m", "4096", "-smp", "2",
         "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
         "-drive", f"if=pflash,format=raw,file={vars_file}",
         "-drive", f"file={disk},format=raw,if=virtio",
         "-netdev", f"user,id=net0,hostfwd=tcp::{HTTPS_PORT}-:8443,"
                    f"hostfwd=tcp::{WEB_PORT}-:8080",
         "-device", "virtio-net-pci,netdev=net0",
         "-device", "virtio-rng-pci", "-vga", "std",
         "-device", "qemu-xhci,id=xhci",
         "-device", "usb-tablet,bus=xhci.0", "-device", "usb-kbd,bus=xhci.0",
         "-serial", f"file:{serial_log}", "-display", "none"],
        stdout=subprocess.DEVNULL,
        stderr=open(work / "qemu-stderr.log", "wb"),
        env={**os.environ,
             "QEMU_MODULE_DIR": str(Path.home() / "workspace/.tools-root/usr/lib/x86_64-linux-gnu/qemu")})
    print(f"v0.12.0 evidence: image={image} work={work}", flush=True)
    client = Client()

    def serial_text():
        return serial_log.read_text(errors="replace") if serial_log.exists() else ""

    def login():
        status, _h, _b = client.post_form("/login", {"pin": T.TEST_PIN})
        return status == 303 and bool(client.cookie)

    def api():
        status, _h, data = client.request("GET", "/api/status")
        return json.loads(data.decode()) if status == 200 else None

    def vm_api(vid):
        st = api()
        return next((v for v in (st or {}).get("vms", []) if v["id"] == vid), {})

    def wait_vm(vid, pred, timeout, desc):
        return wait_for(lambda: (vm_api(vid) if pred(vm_api(vid)) else None),
                        timeout, desc)

    def csrf():
        return csrf_of(client.get("/host")[2])

    def save_shot(vid, name, settle=20):
        """Poll screen.bmp until non-trivial, save PNG to docs/."""
        deadline = time.time() + settle + 120
        best = b""
        while time.time() < deadline:
            status, _h, data = client.request(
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

    def start_vm(vid, timeout=300):
        _s, headers, _b = client.post_form(
            "/vm/action", {"csrf": csrf(), "id": str(vid), "action": "start"})
        ok, msg = flash_of(headers)
        if not ok:
            return False, msg
        v = wait_vm(vid, lambda v: v.get("running") and not v.get("transitional"),
                    timeout, f"VM {vid} running")
        return bool(v), msg

    def stop_vm(vid):
        for _ in range(10):
            _s, headers, _b = client.post_form(
                "/vm/action", {"csrf": csrf(), "id": str(vid), "action": "force"})
            ok, _msg = flash_of(headers)
            if ok:
                break
            time.sleep(3)
        return bool(wait_vm(
            vid, lambda v: v and not v.get("running") and not v.get("transitional"),
            180, f"VM {vid} stopped"))

    evidence = []
    try:
        ok = bool(wait_for(lambda: "ready: web GUI" in serial_text(), 300, "boot"))
        check("YadoOS v0.12.0 boots", ok and bool(wait_for(login, 120, "login")))
        st = api()
        check("api version 0.12.0", bool(st) and st["version"] == "0.12.0",
              json.dumps(st)[:160] if st else "no api")

        # 1. setup progress + cards on host page
        host = client.get("/host")[2]
        m = re.search(r"セットアップ進捗（必須 (\d+)/(\d+)、(\d+)%）", host)
        check("setup progress card", bool(m)
              and "診断バンドル" in host and "通知（Webhook / メール）" in host,
              m.group(0) if m else "not found")
        evidence.append(f"setup progress: {m.group(0) if m else 'MISSING'}")

        # history: shorten interval first so samples appear
        _s, headers, _b = client.post_form("/host/history-settings", {
            "csrf": csrf(), "history_enabled": "on",
            "history_interval_secs": "10", "history_keep_days": "7"})
        ok, msg = flash_of(headers)
        check("history settings save (10s interval)", ok, msg)

        # 2. diagnostic bundle
        _s, headers, _b = client.post_form("/host/diag", {
            "csrf": csrf(), "mask_ip_mac": "on", "log_lines": "200"})
        ok, msg = flash_of(headers)
        check("diag bundle job started", ok, msg)
        name = wait_for(
            lambda: (re.search(r"(yadoos-diag-[\w.-]+\.zip)",
                               client.get("/host")[2]) or [None, None])[1],
            180, "diag bundle listed")
        check("diag bundle listed", bool(name), str(name))
        if name:
            status, _h, data = client.request(
                "GET", f"/host/diag/download?name={name}")
            entries = []
            if status == 200:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    entries = [(i.filename, i.file_size) for i in z.infolist()]
                    blob = b"".join(z.read(i.filename) for i in z.infolist()
                                    if i.file_size < 2000000)
            check("diag bundle download + contents",
                  status == 200 and len(entries) >= 3
                  and T.TEST_PIN.encode() not in blob,
                  f"{name} {len(data)} bytes entries={entries}")
            evidence.append(f"diag bundle: {name} {len(data)} bytes")
            evidence += [f"  {n} {s}" for n, s in entries]

        # 3. notification test -> local webhook receiver
        _s, headers, _b = client.post_form("/host/notify/test", {
            "csrf": csrf(), "notify_enabled": "on",
            "webhook_url": f"http://10.0.2.2:{HOOK_PORT}/hook",
            "webhook_format": "generic",
            "smtp_host": "", "smtp_port": "0", "smtp_security": "starttls",
            "smtp_user": "", "smtp_from": "", "smtp_to": "",
            "min_level": "info", "cooldown_secs": "0"})
        ok, msg = flash_of(headers)
        check("notify test job started", ok, msg)
        got = wait_for(lambda: received or None, 120, "webhook received")
        check("webhook received by local receiver", bool(got),
              received[0][2][:200].decode("utf-8", "replace") if received else "")
        if received:
            evidence.append("webhook payload: "
                            + received[0][2].decode("utf-8", "replace"))
        host = wait_for(lambda: (lambda h: h if "送信成功" in h else None)(
            client.get("/host")[2]), 60, "notify success shown")
        check("notify success shown on host page", bool(host))

        # 4. history JSON (samples after interval)
        def hist():
            status, _h, data = client.request("GET", "/api/history?range=1h")
            if status != 200:
                return None
            d = json.loads(data.decode())
            return d if d.get("samples") else None
        h = wait_for(hist, 180, "history samples")
        check("history JSON has samples", bool(h),
              json.dumps((h or {}).get("samples", [])[-1:])[:200])
        if h:
            (DOCS / "v0120-history.json").write_text(
                json.dumps(h, ensure_ascii=False, indent=1))
            evidence.append(f"history samples: {len(h['samples'])} "
                            f"last={h['samples'][-1]}")
        page = client.get("/metrics-history")[2]
        check("metrics history page", "リソース履歴" in page
              and "data-history-range" in page)

        # external backup card presence (real USB unverified)
        backup = client.get("/backup")[2]
        check("external backup card", "外部バックアップ（USB等へコピー）" in backup
              and "候補デバイス" in backup)

        # 5. VM firewall: create VM 201, save rule, start with it
        _s, headers, _b = client.post_form("/vm/create", wizard(
            csrf(), 201, "fw-guest", "linux", ram_mib="128"))
        ok, msg = flash_of(headers)
        check("create VM 201 (fw)", ok, msg)
        _s, headers, _b = client.post_form("/vm/firewall", {
            "csrf": csrf(), "id": "201", "fw_count": "1",
            "fw0_use": "on", "fw0_enabled": "on",
            "fw0_direction": "out", "fw0_action": "drop",
            "fw0_proto": "tcp", "fw0_src": "", "fw0_dst": "203.0.113.0/24",
            "fw0_port": "443", "fw0_note": "evidence-rule"})
        ok, msg = flash_of(headers)
        check("fw rule saved", ok, msg)
        evidence.append(f"fw save: {msg}")
        v = vm_api(201)
        check("fw_rules in API", v.get("fw_rules") == 1, json.dumps(v)[:200])
        page = client.get("/vm?id=201")[2]
        check("fw rule shown on VM page", "evidence-rule" in page
              and "ファイアウォール（VM単位）" in page)
        ok, msg = start_vm(201)
        check("VM 201 starts with fw rule", ok, msg)
        time.sleep(10)
        ok, detail = save_shot(201, "v0120-fw-vm.png", settle=10)
        check("VM 201 screen", ok, detail)
        check("stop VM 201", stop_vm(201))

        # 6. MSX (C-BIOS) + PC-98 (DOSBox-X) + X68000 no-ROM
        for vid, preset, label in [(202, "msx", "MSX"), (203, "pc98", "PC-98"),
                                   (204, "x68000", "X68000")]:
            # Wizard create with sound off: the retro preset
            # defaults to host audio, which honestly refuses to
            # start on a soundless (nested QEMU) host.
            _s, headers, _b = client.post_form("/vm/create", wizard(
                csrf(), vid, f"{preset}-evidence", preset,
                sound="none", audio_backend="none"))
            ok, msg = flash_of(headers)
            check(f"create {label} VM {vid}", ok, msg)
            v = vm_api(vid)
            check(f"{label} arch in API", v.get("arch") == preset,
                  json.dumps(v)[:200])
        ok, msg = start_vm(202)
        check("MSX starts (C-BIOS, no user ROM)", ok, msg)
        time.sleep(15)
        ok, detail = save_shot(202, "v0120-msx-cbios.png", settle=30)
        check("MSX C-BIOS screen", ok, detail)
        evidence.append(f"msx screen: {detail}")
        check("stop MSX", stop_vm(202))

        ok, msg = start_vm(203)
        check("PC-98 starts (DOSBox-X, no ROM)", ok, msg)
        time.sleep(20)
        ok, detail = save_shot(203, "v0120-pc98-dosbox.png", settle=30)
        check("PC-98 screen", ok, detail)
        evidence.append(f"pc98 screen: {detail}")
        check("stop PC-98", stop_vm(203))

        _s, headers, _b = client.post_form(
            "/vm/action", {"csrf": csrf(), "id": "204", "action": "start"})
        ok, msg = flash_of(headers)
        check("X68000 without ROM refused with guidance",
              not ok and ("ROM" in msg), msg)
        evidence.append(f"x68000 no-ROM error: {msg}")
        (DOCS / "v0120-x68000-norom.txt").write_text(msg + "\n")

        # 7. Secure Boot + TPM 2.0
        _s, headers, _b = client.post_form("/vm/create", wizard(
            csrf(), 205, "secboot-guest", "windows", ram_mib="2048",
            firmware="uefi", disk0_bus="sata", nic0_model="e1000",
            rtc_base="localtime", secure_boot="on", tpm="tpm2-tis", secboot_present="1"))
        ok, msg = flash_of(headers)
        check("create SecureBoot+TPM VM 205", ok, msg)
        v = vm_api(205)
        check("secure_boot/tpm in API",
              v.get("secure_boot") is True and v.get("tpm") == "tpm2-tis",
              json.dumps(v)[:240])
        ok, msg = start_vm(205)
        check("SecureBoot+TPM VM starts", ok, msg)
        time.sleep(25)
        ok, detail = save_shot(205, "v0120-secboot-tpm.png", settle=30)
        check("SecureBoot VM UEFI screen", ok, detail)
        evidence.append(f"secboot screen: {detail}")
        check("stop VM 205", stop_vm(205))
        page = client.get("/vm?id=205")[2]
        m = re.search(r"NVRAM</th><td>([^<]+)", page)
        t = re.search(r"TPM</th><td>([^<]+)", page)
        check("NVRAM vars + TPM state on VM page",
              bool(m) and "PK あり" in m.group(1)
              and bool(t) and "あり" in t.group(1),
              f"NVRAM={m.group(1) if m else '?'} TPM={t.group(1) if t else '?'}")
        evidence.append(f"NVRAM: {m.group(1) if m else '?'}")
        evidence.append(f"TPM: {t.group(1) if t else '?'}")

        _s, headers, _b = client.post_form("/host/power", {
            "csrf": csrf(), "action": "shutdown", "confirm": "POWER"})
        try:
            rc = qemu.wait(timeout=180)
            check("shutdown", True, f"rc={rc}")
        except subprocess.TimeoutExpired:
            check("shutdown", False, "timeout")
    finally:
        if qemu.poll() is None:
            qemu.kill(); qemu.wait()
        hook.shutdown()
        (DOCS / "v0120-evidence.txt").write_text(
            "\n".join(evidence) + "\n--- serial tail ---\n"
            + serial_text()[-4000:])
    print(f"\n{T.checks - len(T.failures)}/{T.checks} checks passed")
    if T.failures:
        print("FAILURES:", ", ".join(T.failures))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
