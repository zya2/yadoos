//! YadoOS (宿OS): a virtualization-specialized custom OS.
//!
//! Design promise: an update-proof hypervisor. The OS lives on
//! A/B slots on the ESP and is only ever replaced whole into the
//! inactive slot (automatic rollback if it fails to reach health);
//! VM disks, templates and the declarative config live on a
//! separate data partition that updates never touch. This is the
//! direct answer to in-place dist-upgrade failures (e.g. Proxmox
//! VE 8 -> 9 blowing up homelabs that followed the docs).
//!
//! This single Rust binary is PID 1 (mounts, kernel modules, DHCP)
//! and the hypervisor control plane: it supervises real QEMU
//! processes (KVM on hardware, TCG labeled honestly otherwise)
//! directly over QMP. No systemd, no libvirt, no shell, no DB.
//! The console GUI is a desktop window system with
//! room lamps; the web GUI (LAN only, PIN login, HTTPS) manages
//! VMs, snapshots, templates, ISO media, updates and installation.
//!
//! Borrowed parts: the Linux kernel (drivers, KVM) and QEMU
//! (device emulation). Everything else is ours.

mod accounts;
mod backup;
mod brand;
mod font;
mod gui;
mod gunzip;
mod hostdev;
mod installer;
mod ops;
mod migrate;
mod ops2;
mod pool;
mod jpfont;
mod minish;
mod json;
mod retro;
mod rfb;
mod secboot;
mod spice;
mod settings;
mod state;
mod sys;
mod tls;
mod towns;
mod update;
mod vm;
mod vncproxy;
mod web;
mod zip;

use std::path::PathBuf;
use std::time::Duration;

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn main() {
    // /bin/sh is a symlink to this binary (see minish.rs):
    // Xvfb popen()s xkbcomp through /bin/sh, and YadoOS ships
    // no real shell. Invoked as `sh`, run the minimal stand-in.
    let mut argv = std::env::args();
    if let Some(argv0) = argv.next() {
        let name = std::path::Path::new(&argv0)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name == "sh" {
            minish::run(&argv.collect::<Vec<_>>());
        }
    }
    let pid = std::process::id();
    let is_init = pid == 1;
    println!();
    println!("==================================================");
    println!(
        " {} ({}) v{} - virtualization-specialized OS",
        brand::NAME,
        brand::NAME_JP,
        state::VERSION
    );
    println!(" {}", brand::TAGLINE);
    println!(" custom Rust init + QEMU/KVM via QMP, desktop GUI");
    println!("==================================================");

    let data_dir = PathBuf::from(env_or("YADOOS_DATA", "/data"));

    if is_init {
        // PID 1 must be the last thing the OOM killer takes: a
        // live-mode tmpfs filled by an upload must not kill init
        // (audit v0.5.3 upload crash).
        let _ = std::fs::write("/proc/self/oom_score_adj", "-1000");
        sys::setup_filesystems();
        sys::spawn_reaper();
        sys::load_core_modules();
        sys::autoload_modalias();
        let persistence = sys::setup_persistence();
        *state::shared().persistence_data.lock().unwrap() = persistence.data;
        *state::shared().live_mode.lock().unwrap() = persistence.live;
        println!(
            "[init] persistence: data={}{}",
            if persistence.data { "disk" } else { "RAM" },
            if persistence.live {
                " (ISO live mode: ライブモード：再起動で消えます、インストールしてください)"
            } else {
                ""
            }
        );
        sys::autoload_modalias();
        // KVM modules may need a second pass after PCI enumeration.
        for name in [
            "kvm",
            "kvm_intel",
            "kvm_amd",
            "vfio",
            "vfio_iommu_type1",
            "vfio_pci",
            "bridge",
            "tun",
            "vhost_net",
            "8021q",
            // VM firewall (v0.12.0): bridge-family nftables +
            // conntrack in bridged traffic.
            "nf_tables",
            "nf_conntrack",
            "nft_ct",
            "nft_meta_bridge",
            "nf_conntrack_bridge",
            "nft_reject_bridge",
            // Storage pools (v0.13.0): btrfs single/raid1.
            "btrfs",
            "raid6_pq",
            "xor",
            "libblake2b",
            "zstd",
        ] {
            sys::load_module_named(name);
        }
        println!(
            "[init] acceleration: {} ({})",
            vm::accel_available().to_uppercase(),
            vm::kvm_probe().reason()
        );
    } else {
        println!("[init] not PID 1 (pid {pid}): developer mode");
        let _ = std::fs::create_dir_all(&data_dir);
    }

    // A/B health accounting before anything else can fail: a
    // pending slot that never reaches the web GUI rolls back.
    if is_init {
        update::boot_check();
    }

    vm::init(data_dir.clone());
    let loaded = settings::load(&data_dir);
    // Resource history graphs (v0.12.0): sampler reads the live
    // settings each interval, so toggling in the GUI applies
    // without a restart.
    ops2::spawn_history_loop(|| settings::get().history);
    // Storage pools (v0.13.0): mount every configured pool.
    // Failure must never block boot/management: the pool page
    // shows the reason and VM start refuses with guidance.
    for pool in &loaded.pools {
        match pool::ensure_mounted(&data_dir, pool) {
            Ok(msg) => state::log_line(format!("[pool] {}: {msg}", pool.id)),
            Err(e) => state::log_line(format!("[pool] {} マウント失敗: {e}", pool.id)),
        }
    }
    // Periodic replication to peer hosts (v0.13.0).
    std::thread::spawn(migrate::replica_loop);

    if is_init {
        sys::set_hostname(&loaded.hostname);
        if !loaded.governor.is_empty() {
            match vm::set_cpu_governor(&loaded.governor) {
                Ok(msg) => state::log_line(format!("[host] {msg}")),
                Err(e) => state::log_line(format!("[host] {e}")),
            }
        }
        bring_up_network();
        // USB NIC hotplug (e.g. UGREEN CM648 / RTL8156BG plugged
        // in after boot) + boot-enumeration race coverage.
        hostdev::spawn_hotplug_watcher();
    }

    tls::init(data_dir.clone());
    let web_port = std::env::var("YADOOS_WEB_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(loaded.web_port);
    let https_port = std::env::var("YADOOS_HTTPS_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(loaded.https_port);
    web::spawn(data_dir.clone(), web_port, https_port);
    vncproxy::spawn_manager();
    if is_init {
        update::spawn_mark_good();
    }

    // Autostart guests after the web GUI is up (so a bad guest can
    // never block management access).
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(2));
        vm::autostart_all();
    });

    if is_init {
        spawn_gui();
    }

    state::log_line(format!(
        "[init] {} v{} ready: web GUI https port {https_port} (http {web_port} redirects), slot {}, accel {}",
        brand::NAME,
        state::VERSION,
        update::booted_slot(),
        vm::accel_available().to_uppercase()
    ));

    // PID 1 must never exit.
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn bring_up_network() {
    sys::loopback_up();
    // Configured bridges (v0.4.0): when a bridge carries the host
    // IP, it replaces plain NIC DHCP (the uplink is enslaved and
    // the address lives on the bridge). Internal-only bridges are
    // applied after the uplink is up.
    let bridges = settings::get().bridges;
    let host_bridge = bridges
        .iter()
        .any(|b| b.ip_mode != "none" && !b.uplink.is_empty());
    if host_bridge {
        hostdev::apply_all_bridges(&settings::get());
        // Renewal is centralized in hostdev (current-role aware);
        // no detached per-interface threads (audit B-H5).
        hostdev::spawn_lease_renewal();
        return;
    }
    let Some(iface) = sys::find_interface() else {
        eprintln!("[net] no network interface found");
        return;
    };
    println!("[net] interface {iface}");
    *state::shared().iface.lock().unwrap() = Some(iface.clone());
    if let Ok(mac) = sys::iface_mac(&iface) {
        let mac_text = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        println!("[net] MAC {mac_text}");
        *state::shared().mac.lock().unwrap() = Some(mac_text);
    }

    let mut lease = None;
    for attempt in 1..=5 {
        match sys::dhcp_acquire(&iface, Duration::from_secs(3)) {
            Ok(l) => {
                lease = Some(l);
                break;
            }
            Err(e) => {
                eprintln!("[net] DHCP attempt {attempt} failed: {e}");
                std::thread::sleep(Duration::from_millis(500 * attempt));
            }
        }
    }
    let lease = match lease {
        Some(l) => {
            println!(
                "[net] DHCP lease {} mask {} gateway {} dns {} ({} s)",
                sys::fmt_ip(l.addr),
                sys::fmt_ip(l.mask),
                l.gateway.map(sys::fmt_ip).unwrap_or_else(|| "-".into()),
                l.dns
                    .iter()
                    .map(|d| sys::fmt_ip(*d))
                    .collect::<Vec<_>>()
                    .join(","),
                l.lease_secs
            );
            l
        }
        None if !sys::iface_has_carrier(&iface) => {
            // Never park a static IP + default route on a dead port:
            // it hijacks replies once a real NIC (CM648) comes up
            // in the same subnet (real-hardware bug, v0.5.2). The
            // hotplug watcher DHCPs whichever interface gets link.
            eprintln!("[net] DHCP failed and {iface} has no link; waiting for link (watcher will DHCP)");
            if !bridges.is_empty() {
                hostdev::apply_all_bridges(&settings::get());
            }
            return;
        }
        None => {
            eprintln!("[net] DHCP failed; falling back to QEMU user-net static 10.0.2.15");
            sys::Lease {
                addr: [10, 0, 2, 15],
                mask: [255, 255, 255, 0],
                gateway: Some([10, 0, 2, 2]),
                dns: vec![[10, 0, 2, 3]],
                lease_secs: 0,
            }
        }
    };
    *state::shared().ip.lock().unwrap() = Some(sys::fmt_ip(lease.addr));
    match sys::apply_lease(&iface, &lease) {
        Ok(()) => println!("[net] {} is up: {}", iface, sys::fmt_ip(lease.addr)),
        Err(e) => eprintln!("[net] applying address failed: {e}"),
    }

    // Register for central renewal: a real lease renews at half
    // life; the static fallback is tentative and keeps retrying
    // DHCP here and on other carrier-up NICs (audit B-H4/B-H5).
    hostdev::register_lease(&iface, &lease);
    hostdev::spawn_lease_renewal();
    if !bridges.is_empty() {
        hostdev::apply_all_bridges(&settings::get());
    }
}

fn spawn_gui() {
    let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
    if cmdline.split_whitespace().any(|a| a == "yadoos.nogui") {
        println!("[gui] disabled by kernel cmdline (yadoos.nogui)");
        return;
    }
    std::thread::spawn(|| {
        if let Err(e) = gui::run() {
            eprintln!("[gui] desktop unavailable ({e}); text console only, VMs unaffected");
        }
    });
}
