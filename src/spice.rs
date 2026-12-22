//! SPICE console foundation (v0.13.0, feature 6).
//!
//! Pure logic only: port allocation, QEMU argument construction
//! and the per-VM SPICE ticket password rule. Wiring (VmDef
//! fields, the WebSocket proxy, the spice-html5 client pages)
//! lives in vm.rs / web.rs; this module is the single place
//! that knows the SPICE spellings so the integration stays
//! mechanical.
//!
//! Security model (mirrors external VNC, v0.5.5/v0.5.6):
//!
//! * Default: QEMU's SPICE server binds 127.0.0.1 only
//!   ([`spice_internal_port`]). The browser reaches it through
//!   the authenticated Web GUI WebSocket proxy
//!   (`/api/vm/<id>/spice.ws`, session cookie + CSRF), which
//!   pipes bytes to the loopback port. Unlike VNC there is no
//!   server-side pre-authentication: the SPICE ticket handshake
//!   (RSA-OAEP encrypted password) runs end to end between
//!   spice-html5 and QEMU, so the dedicated per-VM password is
//!   handed to the already-authenticated web session. It must
//!   therefore never be the Web PIN and never be reused.
//! * External SPICE is a per-VM explicit opt-in: QEMU binds
//!   [`spice_port`] on the host LAN address (or 0.0.0.0 only
//!   when explicitly chosen) so a native client (remote-viewer
//!   / virt-viewer) can connect directly with the same
//!   dedicated password. Plain SPICE has no transport
//!   encryption (the ticket itself is RSA-encrypted, the
//!   session is not): LAN only, documented in the UI.
//! * The password never appears on the QEMU command line
//!   (visible in /proc). `-spice` is started with
//!   `disable-ticketing=off` and no password; the caller sets
//!   it immediately after spawn via QMP
//!   `set_password` with `protocol: "spice"` (see
//!   [`qmp_set_password_cmd`]), exactly like VNC. Until then
//!   the server fail-closes: every ticket is denied
//!   ("Ticketing is enabled, but no password is set", verified
//!   against QEMU 11.1.4 / spice-server 0.16.0). QEMU 11 has
//!   no plain `password=` spice option at all (only
//!   `password-secret=`), so QMP is the only clean route.
//!
//! Port plan (VM ids are 100..=999):
//!
//! * VNC external/proxy: 5900 + (id - 100)  (5900..=6799)
//! * VNC internal:       VNC + 1000         (6900..=7799)
//! * SPICE external:     6100 + (id - 100)  (6100..=6999)
//! * SPICE internal:     16100 + (id - 100) (16100..=16999)
//!
//! WARNING for the integration: the SPICE external range
//! overlaps the VNC ranges. VM 101's SPICE port (6101) is
//! VM 301's VNC port, and VM 901's SPICE port (6901) is
//! VM 101's VNC internal port. Both listeners only exist
//! when their opt-in is on (SPICE external / VNC external),
//! but validate_vm must reject a configuration where two
//! enabled listeners would collide, or the second QEMU fails
//! to bind at start. The internal SPICE range is deliberately
//! far away so the default (loopback + proxy) path can never
//! collide with anything.
//!
//! Guest requirements: QXL ([`qxl_device_args`]) is the
//! display device SPICE is designed for (dynamic resolution,
//! agent mouse). SPICE also works over std/virtio VGA, but
//! without QXL there is no guest-agent resolution sync.
//! Clipboard sharing, resolution sync and file transfer need
//! the SPICE agent channel ([`vdagent_args`]) plus a guest
//! agent (spice-vdagent on Linux, SPICE guest tools on
//! Windows); without it the console still works.
//! spice-html5 (bundled client) supports display, inputs,
//! cursor, playback (Opus), agent clipboard (UTF-8 text, via
//! navigator.clipboard: secure context required), resize and
//! file transfer. It has no USB-redirection and no record
//! (microphone) channel: [`usbredir_args`] only benefits
//! native clients on the external port.
//!
//! Verified on the build sandbox with the exact Alpine
//! v3.25 binaries from build/cache (QEMU 11.1.4 musl via the
//! rootfs loader, spice-server 0.16.0): qxl-vga + vdagent
//! chardev + usb-redir + `-audiodev spice` +
//! `-spice ...,disable-ticketing=off,agent-mouse=on` boots,
//! QMP `set_password protocol=spice` and `query-spice`
//! answer, and a raw REDQ link handshake accepts the correct
//! RSA-OAEP ticket (auth code 0) and denies a wrong one
//! (code 7, PERMISSION_DENIED). Not verified: a real guest
//! OS with vdagent, spice-html5 in a browser, real hardware.

/// External (LAN, opt-in) SPICE port for a VM: 6100 + (id - 100).
/// VM 101 -> 6101. See the module docs for the overlap with
/// the VNC ranges that validation must guard.
pub fn spice_port(vm_id: u32) -> u16 {
    6100 + (vm_id - 100) as u16
}

/// Loopback QEMU SPICE port: 16100 + (id - 100). Always used
/// when external SPICE is off (the WebSocket proxy connects
/// here); kept far from every VNC/SPICE-external range so the
/// default path cannot collide. When external SPICE is on,
/// QEMU binds [`spice_port`] directly and this port is unused
/// (the proxy then connects to the external bind address,
/// like external VNC does).
pub fn spice_internal_port(vm_id: u32) -> u16 {
    16100 + (vm_id - 100) as u16
}

/// QEMU `-spice` arguments.
///
/// `external=false`: bind 127.0.0.1:[`spice_internal_port`]
/// (`bind` is ignored). `external=true`: bind `bind`:
/// [`spice_port`], where `bind` is the address the caller
/// resolved ("host" LAN IP or "0.0.0.0" for all interfaces);
/// the caller must refuse to start when bind=host but the
/// host has no IP yet, rather than silently widening (same
/// rule as `VmDef::vnc_bind_addr`).
///
/// The password is deliberately NOT part of these arguments:
/// it would be visible in /proc/<pid>/cmdline. Start with
/// ticketing on and no password (fail-closed), then set it
/// via QMP [`qmp_set_password_cmd`] as soon as the QMP socket
/// answers, before telling anyone the console is ready.
///
/// Option choices:
/// * `agent-mouse=on`: absolute mouse via the guest agent
///   when present, server-mode fallback otherwise. Without
///   it the pointer is relative and spice-html5 feels broken.
/// * `streaming-video=off`: spice-html5 cannot use the
///   GStreamer VP8/H.264 streaming path, and the bundled
///   spice-server has no GStreamer plugins in the image;
///   MJPEG/QUIC/LZ image compression still applies.
/// * `gl=off`: no EGL/dmabuf scanout (the image ships no
///   Mesa). Explicit so a future default change cannot
///   silently require it.
/// * Clipboard and agent file transfer stay enabled (the
///   `disable-copy-paste` / `disable-agent-file-xfer`
///   defaults); the per-VM policy toggle, if wanted, belongs
///   in vm.rs next to the other console switches.
pub fn qemu_spice_args(vm_id: u32, external: bool, bind: &str) -> Vec<String> {
    let (addr, port) = if external {
        (bind, spice_port(vm_id))
    } else {
        ("127.0.0.1", spice_internal_port(vm_id))
    };
    vec![
        "-spice".into(),
        format!(
            "port={port},addr={addr},disable-ticketing=off,agent-mouse=on,streaming-video=off,gl=off"
        ),
    ]
}

/// QMP command that sets the SPICE ticket password on a
/// running VM. `connected: "keep"` so rotating the password
/// does not kick the current console session (same as VNC).
pub fn qmp_set_password_cmd(password: &str) -> String {
    format!(
        "{{\"execute\":\"set_password\",\"arguments\":{{\"protocol\":\"spice\",\"password\":{},\"connected\":\"keep\"}}}}",
        crate::json::quoted(password)
    )
}

/// QXL display device arguments (`video=qxl`).
///
/// `vram_mib` is the VM's configured VRAM (the same knob std
/// VGA uses for `vgamem_mb`). QXL has three sizes: `vgamem_mb`
/// is the legacy VGA framebuffer (what firmware/BIOS uses
/// before the QXL driver loads), `ram_size` is the command/
/// surface RAM the guest driver maps, `vram_size` is the
/// device VRAM for surfaces. QEMU defaults are 16 MiB /
/// 64 MiB / 64 MiB. We keep vgamem at the configured value
/// clamped to 16..=64 (below 16 some firmware modes fail;
/// above 64 is wasted on a legacy framebuffer) and scale
/// ram/vram with it, floored at the QEMU defaults so a small
/// vram_mib never makes QXL worse than stock: 2560x1440x32bpp
/// alone is ~14 MiB per surface and the driver keeps several.
/// Values are bytes for ram_size/vram_size (the *_mb aliases
/// exist but byte counts are unambiguous across QEMU versions).
pub fn qxl_device_args(vram_mib: u32) -> Vec<String> {
    let vgamem_mb = vram_mib.clamp(16, 64);
    let ram_mib = vram_mib.saturating_mul(2).clamp(64, 256);
    let vram_mib_dev = vram_mib.clamp(64, 256);
    vec![
        "-device".into(),
        format!(
            "qxl-vga,id=vga0,vgamem_mb={vgamem_mb},ram_size={},vram_size={}",
            ram_mib * 1024 * 1024,
            vram_mib_dev * 1024 * 1024
        ),
    ]
}

/// SPICE agent channel: virtio-serial bus + the well-known
/// `com.redhat.spice.0` port backed by a spicevmc chardev.
///
/// This is what makes clipboard sharing, guest resolution
/// sync, agent mouse and file transfer work; it requires a
/// guest agent (spice-vdagent / SPICE guest tools) but is
/// harmless without one (the port simply stays unopened).
/// Only add it when the guest has a PCI bus for
/// virtio-serial-pci (x86_64/i386 and other PCI arches);
/// the caller gates on arch like the USB controller does.
/// If the VM already gets a virtio-serial bus for other
/// ports, reuse that bus instead of adding a second one.
pub fn vdagent_args() -> Vec<String> {
    vec![
        "-device".into(),
        "virtio-serial-pci,id=virtio-serial0".into(),
        "-chardev".into(),
        "spicevmc,id=vdagent,name=vdagent".into(),
        "-device".into(),
        "virtserialport,bus=virtio-serial0.0,nr=1,chardev=vdagent,name=com.redhat.spice.0".into(),
    ]
}

/// USB redirection slots: `count` usb-redir devices, each
/// backed by its own spicevmc chardev. A native SPICE client
/// (remote-viewer) can then attach a local USB device to the
/// guest. spice-html5 has no usbredir channel, so in the
/// browser these slots are inert; they only pay off on the
/// external port with a native client. Requires a USB
/// controller on the guest (the caller adds qemu-xhci like
/// the tablet/keyboard path and passes its bus id); devices
/// are placed on `xhci.0` to match vm.rs's controller id.
/// `count` is clamped to 4: each slot is a PCI function and
/// more than a handful of redirected devices is never useful.
pub fn usbredir_args(count: usize) -> Vec<String> {
    let mut args = Vec::new();
    for i in 0..count.min(4) {
        args.push("-chardev".into());
        args.push(format!("spicevmc,id=usbredir{i},name=usbredir"));
        args.push("-device".into());
        args.push(format!(
            "usb-redir,chardev=usbredir{i},id=usbredirdev{i},bus=xhci.0"
        ));
    }
    args
}

/// SPICE audio backend: guest sound goes to the SPICE
/// playback channel (Opus) instead of the host ALSA device,
/// and the record channel carries the client microphone when
/// the client supports it (spice-html5: playback only, no
/// microphone). This replaces the `alsa`/`none` audiodev
/// (same `snd0` id the sound devices reference), so the
/// caller picks exactly one backend per VM: host speakers
/// or the remote console, not both. Needs the
/// qemu-audio-spice module in the image.
pub fn spice_audio_args() -> Vec<String> {
    vec!["-audiodev".into(), "spice,id=snd0".into()]
}

/// SPICE ticket password rule: 8..=32 ASCII alphanumerics.
/// Unlike VNC's DES-truncated 8 chars, SPICE tickets are
/// RSA-encrypted and can be long; 8 is the floor because
/// this password is the only credential on the external
/// port. Alphanumeric only so it is safe in yadoos.conf,
/// URLs and shell copy-paste, and unambiguous when read
/// aloud to type into remote-viewer.
pub fn valid_spice_password(pw: &str) -> bool {
    (8..=32).contains(&pw.len()) && pw.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Generate a 16-char SPICE password from /dev/urandom
/// (same unambiguous alphabet as the VNC generator: no
/// 0/O/1/l/I). Empty string if randomness is unavailable
/// (fail closed: the caller must not start external SPICE
/// or hand out a console with an empty password).
pub fn generate_spice_password() -> String {
    use std::io::Read as _;
    const CHARS: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let mut buf = [0u8; 16];
    match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)) {
        Ok(()) => buf
            .iter()
            .map(|b| CHARS[(*b as usize) % CHARS.len()] as char)
            .collect(),
        Err(_) => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports() {
        assert_eq!(spice_port(100), 6100);
        assert_eq!(spice_port(101), 6101);
        assert_eq!(spice_port(999), 6999);
        assert_eq!(spice_internal_port(100), 16100);
        assert_eq!(spice_internal_port(101), 16101);
        assert_eq!(spice_internal_port(999), 16999);
        // Internal range never collides with VNC (5900..=6799
        // external, 6900..=7799 internal) or SPICE external.
        for id in 100..=999 {
            let p = spice_internal_port(id);
            assert!(!(5900..=7799).contains(&p), "id {id} port {p}");
        }
        // Distinct per VM.
        let mut seen = std::collections::HashSet::new();
        for id in 100..=999 {
            assert!(seen.insert(spice_port(id)));
            assert!(seen.insert(spice_internal_port(id)));
        }
    }

    #[test]
    fn spice_args_loopback_by_default() {
        let args = qemu_spice_args(101, false, "0.0.0.0");
        assert_eq!(args[0], "-spice");
        // bind is ignored when not external: loopback only.
        assert!(args[1].contains("addr=127.0.0.1"), "{}", args[1]);
        assert!(args[1].contains("port=16101"), "{}", args[1]);
        assert!(args[1].contains("disable-ticketing=off"), "{}", args[1]);
        assert!(args[1].contains("agent-mouse=on"), "{}", args[1]);
        // Password must never ride the command line.
        assert!(!args[1].contains("password"), "{}", args[1]);
    }

    #[test]
    fn spice_args_external() {
        let args = qemu_spice_args(101, true, "192.168.1.10");
        assert!(args[1].contains("addr=192.168.1.10"), "{}", args[1]);
        assert!(args[1].contains("port=6101"), "{}", args[1]);
        let args = qemu_spice_args(999, true, "0.0.0.0");
        assert!(args[1].contains("addr=0.0.0.0"), "{}", args[1]);
        assert!(args[1].contains("port=6999"), "{}", args[1]);
    }

    #[test]
    fn qmp_password_cmd() {
        let cmd = qmp_set_password_cmd("TestPass123");
        assert!(cmd.contains("\"protocol\":\"spice\""), "{cmd}");
        assert!(cmd.contains("\"password\":\"TestPass123\""), "{cmd}");
        assert!(cmd.contains("\"connected\":\"keep\""), "{cmd}");
        // JSON escaping still applies to odd input.
        assert!(qmp_set_password_cmd("a\"b").contains("a\\\"b"));
    }

    #[test]
    fn qxl_args() {
        // Default-ish VRAM: QEMU stock ram/vram floors apply.
        let args = qxl_device_args(16);
        assert_eq!(
            args,
            vec![
                "-device",
                "qxl-vga,id=vga0,vgamem_mb=16,ram_size=67108864,vram_size=67108864"
            ]
        );
        // Tiny configured VRAM is clamped up, never below stock.
        assert!(qxl_device_args(4)[1].contains("vgamem_mb=16"));
        // Large VRAM scales ram/vram but caps vgamem.
        let big = qxl_device_args(256);
        assert!(big[1].contains("vgamem_mb=64"), "{}", big[1]);
        assert!(big[1].contains("ram_size=268435456"), "{}", big[1]);
        assert!(big[1].contains("vram_size=268435456"), "{}", big[1]);
        // Absurd values cannot overflow.
        let huge = qxl_device_args(u32::MAX);
        assert!(huge[1].contains("vgamem_mb=64"), "{}", huge[1]);
    }

    #[test]
    fn vdagent_args_shape() {
        let args = vdagent_args();
        let joined = args.join(" ");
        assert!(joined.contains("virtio-serial-pci"), "{joined}");
        assert!(
            joined.contains("spicevmc,id=vdagent,name=vdagent"),
            "{joined}"
        );
        assert!(joined.contains("name=com.redhat.spice.0"), "{joined}");
    }

    #[test]
    fn usbredir_args_shape() {
        assert!(usbredir_args(0).is_empty());
        let two = usbredir_args(2).join(" ");
        assert!(two.contains("spicevmc,id=usbredir0,name=usbredir"), "{two}");
        assert!(two.contains("usb-redir,chardev=usbredir1"), "{two}");
        // Clamped to 4 slots.
        let many = usbredir_args(99).join(" ");
        assert!(many.contains("usbredir3"), "{many}");
        assert!(!many.contains("usbredir4"), "{many}");
    }

    #[test]
    fn audio_args_shape() {
        assert_eq!(spice_audio_args(), vec!["-audiodev", "spice,id=snd0"]);
    }

    #[test]
    fn password_rule() {
        assert!(valid_spice_password("abcd1234"));
        assert!(valid_spice_password(&"a".repeat(32)));
        assert!(!valid_spice_password("short12")); // 7 chars
        assert!(!valid_spice_password(&"a".repeat(33)));
        assert!(!valid_spice_password("has space123"));
        assert!(!valid_spice_password("sym!bol123"));
        assert!(!valid_spice_password(""));
        assert!(!valid_spice_password("パスワード1234"));
    }

    #[test]
    fn generated_password_is_valid() {
        let pw = generate_spice_password();
        // /dev/urandom exists on every supported host; if it
        // somehow does not, the contract is "" (fail closed).
        assert!(pw.is_empty() || valid_spice_password(&pw), "{pw}");
        if !pw.is_empty() {
            assert_eq!(pw.len(), 16);
        }
    }
}
