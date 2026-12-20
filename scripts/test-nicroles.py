#!/usr/bin/env python3
"""NIC role separation (v0.6.0): management plane reachable only
via the management NIC.

Three virtio NICs on separate QEMU user nets, each hostfwd to
guest :8443. Assign eth0=mgmt, eth1=vm, eth2=unused: only eth0's
hostfwd may answer. Bridge vmbr0 on the vm NIC must carry no host
IP. Then swap roles without confirming: after the 60s pending
window the original management path must return by itself.
"""
import http.client
import importlib.util
import json
import os
import shutil
import ssl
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
check, find_qemu, wait_for = T.check, T.find_qemu, T.wait_for
ROOT = Path(__file__).resolve().parent.parent
P = [18461, 18462, 18463]
ctx = ssl._create_unverified_context()


def req(port, method, path, cookie="", fields=None, timeout=10):
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=ctx)
    headers = {}
    if cookie:
        headers["Cookie"] = cookie
    body = None
    if fields is not None:
        body = urllib.parse.urlencode(fields)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    conn.request(method, path, body=body, headers=headers)
    r = conn.getresponse()
    data = r.read()
    out = {k.lower(): v for k, v in r.getheaders()}
    conn.close()
    return r.status, out, data.decode("utf-8", "replace")


def login(port):
    try:
        status, headers, _ = req(port, "POST", "/login", fields={"pin": T.TEST_PIN})
    except Exception:
        return ""
    cookie = headers.get("set-cookie", "").split(";")[0]
    return cookie if status == 303 and cookie else ""


def reachable(port):
    """True if the management plane answers on this NIC's net."""
    try:
        status, _, body = req(port, "GET", "/login", timeout=6)
        return status == 200 and "YadoOS" in body or status in (200, 303)
    except Exception:
        return False


def api(port, cookie):
    status, _, body = req(port, "GET", "/api/status", cookie)
    return json.loads(body) if status == 200 else {}


def main():
    image = ROOT.parent / "yadoos-v0.10.0.img"
    assert image.exists(), image
    ovmf_dirs = [Path("/usr/share/OVMF"),
                 Path.home() / "workspace/.tools-root/usr/share/OVMF"]
    ovmf_code = next(d / "OVMF_CODE_4M.fd" for d in ovmf_dirs
                     if (d / "OVMF_CODE_4M.fd").exists())
    work = Path(tempfile.mkdtemp(prefix="yado-roles-", dir=ROOT / "build"))
    disk = work / "disk.img"
    subprocess.run(["cp", "--sparse=always", str(image), str(disk)], check=True)
    T.inject_test_pin(disk)
    vars_file = work / "OVMF_VARS.fd"
    shutil.copy2(ovmf_code.parent / "OVMF_VARS_4M.fd", vars_file)
    serial_log = work / "serial.log"
    args = [find_qemu(), "-machine", "pc", "-m", "2048", "-smp", "2",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={vars_file}",
            "-drive", f"file={disk},format=raw,if=virtio"]
    for i, port in enumerate(P):
        args += ["-netdev", f"user,id=net{i},hostfwd=tcp::{port}-:8443",
                 "-device", f"virtio-net-pci,netdev=net{i},id=nic{i}"]
    args += ["-device", "virtio-rng-pci", "-vga", "std",
             "-device", "qemu-xhci,id=xhci",
             "-device", "usb-tablet,bus=xhci.0", "-device", "usb-kbd,bus=xhci.0",
             "-serial", f"file:{serial_log}", "-display", "none"]
    qemu = subprocess.Popen(
        args, stdout=subprocess.DEVNULL,
        stderr=open(work / "qemu-stderr.log", "wb"),
        env={**os.environ, "QEMU_MODULE_DIR": str(
            Path.home() / "workspace/.tools-root/usr/lib/x86_64-linux-gnu/qemu")})

    def serial():
        return serial_log.read_text(errors="replace") if serial_log.exists() else ""

    try:
        check("boots with three NICs",
              bool(wait_for(lambda: "ready: web GUI" in serial(), 300, "boot")))
        cookie = ""
        check("login via eth0", bool(wait_for(
            lambda: bool(login(P[0])), 120, "login")))
        cookie = login(P[0])
        st = api(P[0], cookie)
        nics = {n["name"]: n for n in st.get("nic_roles", [])}
        check("api lists 3 NICs with roles",
              len(nics) == 3 and all(n["role"] == "both" for n in nics.values()),
              f"nics={nics}")
        check("firewall applied", bool(wait_for(
            lambda: api(P[0], cookie).get("firewall_ok") is True
            and api(P[0], cookie).get("firewall_rules", 0) >= 1,
            30, "firewall")))
        mac = {name: n["mac"].replace(":", "-") for name, n in nics.items()}
        _, _, host_html = req(P[0], "GET", "/host", cookie)
        csrf = T.csrf_of(host_html)
        check("host page shows NIC role form", "NICの役割" in host_html and bool(csrf))

        # eth0=mgmt, eth1=vm, eth2=unused
        fields = {"csrf": csrf,
                  f"role_{mac['eth0']}": "mgmt",
                  f"role_{mac['eth1']}": "vm",
                  f"role_{mac['eth2']}": "unused"}
        req(P[0], "POST", "/host/nic-roles", cookie, fields)
        time.sleep(6)
        check("management reachable via mgmt NIC eth0", reachable(P[0]))
        check("management unreachable via vm NIC eth1", not reachable(P[1]))
        check("management unreachable via unused NIC eth2", not reachable(P[2]))
        cookie = login(P[0]) or cookie
        st = api(P[0], cookie)
        nics = {n["name"]: n for n in st.get("nic_roles", [])}
        check("roles applied (mgmt/vm/unused)",
              nics.get("eth0", {}).get("role") == "mgmt"
              and nics.get("eth1", {}).get("role") == "vm"
              and nics.get("eth2", {}).get("role") == "unused",
              f"nics={nics}")
        check("vm NIC has no host IP", nics.get("eth1", {}).get("addr", "x") == "")
        check("management_ips only from mgmt NIC",
              st.get("management_ips") == ["10.0.2.15"],
              f"mgmt={st.get('management_ips')}")
        _, _, host_html = req(P[0], "GET", "/host", cookie)
        csrf = T.csrf_of(host_html)
        req(P[0], "POST", "/host/bridge/confirm", cookie, {"csrf": csrf})
        time.sleep(2)
        st = api(P[0], cookie)
        check("roles confirmed and persisted (no pending)",
              st.get("pending_bridge") is None)

        # Bridge on the vm NIC: no host IP allowed.
        _, _, host_html = req(P[0], "GET", "/host", cookie)
        csrf = T.csrf_of(host_html)
        req(P[0], "POST", "/host/bridge", cookie, {
            "csrf": csrf, "name": "vmbr0", "uplink": "eth1",
            "ip_mode": "dhcp", "ip": "", "mask": "", "gateway": "", "dns": ""})
        time.sleep(6)
        check("management still via eth0 after vm bridge", reachable(P[0]))
        check("management still unreachable via vm bridge net", not reachable(P[1]))
        cookie = login(P[0]) or cookie
        _, _, host_html = req(P[0], "GET", "/host", cookie)
        csrf = T.csrf_of(host_html)
        req(P[0], "POST", "/host/bridge/confirm", cookie, {"csrf": csrf})
        time.sleep(2)
        st = api(P[0], cookie)
        bridges = {b["name"]: b for b in st.get("bridges", [])}
        check("vm bridge forced to no host IP",
              bridges.get("vmbr0", {}).get("ip_mode") == "none",
              f"bridges={bridges}")

        # Swap management to eth1 but never confirm: 60s revert.
        _, _, host_html = req(P[0], "GET", "/host", cookie)
        csrf = T.csrf_of(host_html)
        req(P[0], "POST", "/host/nic-roles", cookie, {
            "csrf": csrf,
            f"role_{mac['eth0']}": "vm",
            f"role_{mac['eth1']}": "mgmt",
            f"role_{mac['eth2']}": "unused"})
        check("after swap, management moves to eth1",
              bool(wait_for(lambda: reachable(P[1]), 60, "swap to eth1")))
        check("after swap, eth0 management gone", not reachable(P[0]))
        check("unconfirmed role change auto-reverts to eth0",
              bool(wait_for(lambda: reachable(P[0]), 120, "revert to eth0")))
        cookie = login(P[0]) or cookie
        st = api(P[0], cookie)
        nics = {n["name"]: n for n in st.get("nic_roles", [])}
        check("roles back to mgmt/vm/unused after revert",
              nics.get("eth0", {}).get("role") == "mgmt"
              and nics.get("eth1", {}).get("role") == "vm",
              f"nics={nics}")
    finally:
        qemu.terminate()
        try:
            qemu.wait(timeout=10)
        except subprocess.TimeoutExpired:
            qemu.kill()
    print(f"nicroles: {T.checks - len(T.failures)}/{T.checks} passed")
    return 1 if T.failures else 0


if __name__ == "__main__":
    sys.exit(main())
