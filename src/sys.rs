//! Low-level system setup for PID 1: mounts, kernel-module loading,
//! interface configuration (ioctl) and a raw-packet DHCP client.
//!
//! Everything here is std-only. The handful of libc functions we need are
//! declared directly as FFI (the binary is statically linked against musl,
//! so these symbols are always present). No external crates.

use std::ffi::CString;
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::Duration;

// ---------------------------------------------------------------- FFI ----

#[allow(non_camel_case_types)]
type c_int = i32;
#[allow(non_camel_case_types)]
type c_uint = u32;
#[allow(non_camel_case_types)]
type c_ulong = u64;
#[allow(non_camel_case_types)]
type c_void = std::ffi::c_void;

extern "C" {
    fn mount(
        source: *const u8,
        target: *const u8,
        fstype: *const u8,
        flags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, len: c_uint) -> c_int;
    fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        addr: *const c_void,
        addrlen: c_uint,
    ) -> isize;
    fn recvfrom(
        fd: c_int,
        buf: *mut c_void,
        len: usize,
        flags: c_int,
        addr: *mut c_void,
        addrlen: *mut c_uint,
    ) -> isize;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void, len: c_uint) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn chown(path: *const u8, uid: c_uint, gid: c_uint) -> c_int;
    fn sethostname(name: *const u8, len: usize) -> c_int;
    fn sync();
    fn umount2(target: *const u8, flags: c_int) -> c_int;
    fn syscall(num: c_ulong, ...) -> isize;
}

fn errno() -> io::Error {
    io::Error::last_os_error()
}

fn cstr(s: &str) -> CString {
    CString::new(s).unwrap_or_else(|_| CString::new("").unwrap())
}

// --------------------------------------------------------------- mounts ----

pub fn mount_fs(source: &str, target: &str, fstype: &str, flags: u64, data: Option<&str>) -> bool {
    let _ = std::fs::create_dir_all(target);
    let (s, t, f) = (cstr(source), cstr(target), cstr(fstype));
    let d = data.map(cstr);
    let dptr = d
        .as_ref()
        .map(|d| d.as_ptr() as *const c_void)
        .unwrap_or(std::ptr::null());
    let rc = unsafe {
        mount(
            s.as_ptr() as *const u8,
            t.as_ptr() as *const u8,
            f.as_ptr() as *const u8,
            flags,
            dptr,
        )
    };
    if rc != 0 {
        eprintln!("[init] mount {fstype} on {target} failed: {}", errno());
        false
    } else {
        true
    }
}

pub const MS_RDONLY: u64 = 1;
pub const MS_SYNCHRONOUS: u64 = 16;

/// Unmount (cleanup / verification). MNT_DETACH fallback
/// is deliberately not used: a busy mount is a real error here.
pub fn umount_fs(target: &str) -> Result<(), String> {
    let t = cstr(target);
    let rc = unsafe { umount2(t.as_ptr() as *const u8, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("umount {target}: {}", errno()))
    }
}

/// Ask the kernel to re-read a disk's partition table (BLKRRPART)
/// after a new GPT is written.
pub fn reread_partition_table(dev_path: &str) {
    use std::os::unix::io::AsRawFd;
    if let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dev_path)
    {
        let rc = unsafe { ioctl(file.as_raw_fd(), 0x125f) };
        if rc != 0 {
            eprintln!("[init] BLKRRPART {dev_path}: {}", errno());
        }
    }
}
/// Attach a regular file to a free loop device, read-only
/// (Ventoy installer path: mount the .iso file itself).
/// Returns the loop device path; detach with detach_loop().
pub fn attach_loop(file: &Path) -> Result<String, String> {
    use std::os::unix::io::AsRawFd;
    const LOOP_CTL_GET_FREE: u64 = 0x4c82;
    const LOOP_SET_FD: u64 = 0x4c00;
    const LOOP_SET_STATUS64: u64 = 0x4c04;
    const LO_FLAGS_READ_ONLY: u32 = 1;
    const LO_FLAGS_AUTOCLEAR: u32 = 4;
    let control = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/loop-control")
        .map_err(|e| format!("/dev/loop-control を開けません: {e}"))?;
    let index = unsafe { ioctl(control.as_raw_fd(), LOOP_CTL_GET_FREE) };
    if index < 0 {
        return Err(format!("空きloopデバイスがありません: {}", errno()));
    }
    let dev = format!("/dev/loop{index}");
    let backing = std::fs::File::open(file)
        .map_err(|e| format!("{} を開けません: {e}", file.display()))?;
    let loop_dev = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&dev)
        .map_err(|e| format!("{dev} を開けません: {e}"))?;
    let rc = unsafe { ioctl(loop_dev.as_raw_fd(), LOOP_SET_FD, backing.as_raw_fd()) };
    if rc < 0 {
        return Err(format!("loop接続失敗: {}", errno()));
    }
    // struct loop_info64: flags at offset 52 (u32). Zeroed
    // otherwise; autoclear detaches on last close as a backstop.
    let mut info = [0u8; 232];
    info[52..56].copy_from_slice(&(LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR).to_le_bytes());
    let rc = unsafe {
        ioctl(
            loop_dev.as_raw_fd(),
            LOOP_SET_STATUS64,
            info.as_ptr() as *const c_void,
        )
    };
    if rc < 0 {
        let _ = detach_loop(&dev);
        return Err(format!("loop読み取り専用設定失敗: {}", errno()));
    }
    Ok(dev)
}

pub fn detach_loop(dev: &str) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    const LOOP_CLR_FD: u64 = 0x4c01;
    let loop_dev = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dev)
        .map_err(|e| format!("{dev} を開けません: {e}"))?;
    let rc = unsafe { ioctl(loop_dev.as_raw_fd(), LOOP_CLR_FD, 0) };
    if rc < 0 {
        Err(format!("loop切断失敗: {}", errno()))
    } else {
        Ok(())
    }
}

pub const MS_NOSUID: u64 = 2;
pub const MS_NODEV: u64 = 4;
pub const MS_NOEXEC: u64 = 8;
pub const MS_REMOUNT: u64 = 32;
pub const MS_BIND: u64 = 4096;

pub fn setup_filesystems() {
    mount_fs(
        "proc",
        "/proc",
        "proc",
        MS_NOSUID | MS_NODEV | MS_NOEXEC,
        None,
    );
    mount_fs(
        "sysfs",
        "/sys",
        "sysfs",
        MS_NOSUID | MS_NODEV | MS_NOEXEC,
        None,
    );
    mount_fs("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, Some("mode=755"));
    mount_fs(
        "tmpfs",
        "/tmp",
        "tmpfs",
        MS_NOSUID | MS_NODEV,
        Some("mode=1777,size=256m"),
    );
    mount_fs(
        "tmpfs",
        "/dev/shm",
        "tmpfs",
        MS_NOSUID | MS_NODEV,
        Some("mode=1777,size=50%"),
    );
    mount_fs(
        "tmpfs",
        "/run",
        "tmpfs",
        MS_NOSUID | MS_NODEV,
        Some("mode=755,size=16m"),
    );
    for d in ["/data", "/etc", "/run", "/dev/shm", "/mnt"] {
        let _ = std::fs::create_dir_all(d);
    }
    // /data ownership is set in setup_persistence(), after the real
    // partition (or the RAM fallback) has been mounted there.
    set_hostname(crate::brand::HOSTNAME);
}

/// Set the kernel hostname (settings hostname; applied at boot and
/// immediately when changed in admin/GUI).
pub fn set_hostname(name: &str) {
    let host = cstr(name);
    unsafe { sethostname(host.as_ptr() as *const u8, name.len()) };
    let _ = std::fs::write("/etc/hostname", format!("{name}\n"));
    let _ = std::fs::write(
        "/etc/hosts",
        format!("127.0.0.1 localhost {name}\n::1 localhost\n"),
    );
}

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

extern "C" {
    fn clock_settime(clk: c_int, ts: *const Timespec) -> c_int;
    fn getuid() -> u32;
}

pub fn is_root() -> bool {
    (unsafe { getuid() }) == 0
}

/// Set the system clock (NTP sync). Needs root; silently no-ops in
/// developer mode.
pub fn set_system_time(unix_secs: i64, nanos: i64) -> io::Result<()> {
    let ts = Timespec {
        tv_sec: unix_secs,
        tv_nsec: nanos,
    };
    let rc = unsafe { clock_settime(0, &ts) }; // CLOCK_REALTIME
    if rc == 0 {
        Ok(())
    } else {
        Err(errno())
    }
}

pub fn chown_path(path: &str, uid: u32, gid: u32) {
    let p = cstr(path);
    unsafe { chown(p.as_ptr() as *const u8, uid, gid) };
}

// ---------------------------------------------------------- kernel mods ----

const SYS_FINIT_MODULE: u64 = 313;

/// Load a .ko file with finit_module(2). Already-loaded (EEXIST) is fine.
pub fn load_module(path: &Path) -> io::Result<()> {
    let file = std::fs::File::open(path)?;
    let empty = cstr("");
    let rc = unsafe {
        syscall(
            SYS_FINIT_MODULE,
            file.as_raw_fd(),
            empty.as_ptr(),
            0 as c_int,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        let e = errno();
        if e.raw_os_error() == Some(17) {
            Ok(()) // EEXIST: already loaded
        } else {
            Err(e)
        }
    }
}

/// Kernel-module database parsed from modules.dep / modules.alias as
/// shipped in the initramfs (filtered by build.py to the drivers we carry:
/// common storage, filesystems and wired NICs, plus their dependencies).
struct ModuleDb {
    /// normalised name -> path of the decompressed .ko
    paths: std::collections::HashMap<String, std::path::PathBuf>,
    /// normalised name -> normalised dependency names
    deps: std::collections::HashMap<String, Vec<String>>,
    /// (modalias glob pattern, normalised module name)
    aliases: Vec<(String, String)>,
}

fn norm_module(name: &str) -> String {
    name.trim_end_matches(".ko").replace('-', "_")
}

fn module_db() -> &'static ModuleDb {
    static DB: std::sync::OnceLock<ModuleDb> = std::sync::OnceLock::new();
    DB.get_or_init(|| {
        let mut db = ModuleDb {
            paths: std::collections::HashMap::new(),
            deps: std::collections::HashMap::new(),
            aliases: Vec::new(),
        };
        // /lib/modules/<kernel-version>/modules.dep
        let mut dir = None;
        if let Ok(entries) = std::fs::read_dir("/lib/modules") {
            for e in entries.flatten() {
                let candidate = e.path();
                if candidate.join("modules.dep").exists() {
                    dir = Some(candidate);
                    break;
                }
            }
        }
        let Some(dir) = dir else {
            eprintln!("[init] no /lib/modules/*/modules.dep found");
            return db;
        };
        if let Ok(text) = std::fs::read_to_string(dir.join("modules.dep")) {
            for line in text.lines() {
                let Some((path, deps)) = line.split_once(':') else {
                    continue;
                };
                let path = path.trim();
                let base = path.rsplit('/').next().unwrap_or(path);
                let name = norm_module(base);
                db.paths.insert(name.clone(), dir.join(path));
                db.deps.insert(
                    name,
                    deps.split_whitespace()
                        .map(|d| norm_module(d.rsplit('/').next().unwrap_or(d)))
                        .collect(),
                );
            }
        }
        if let Ok(text) = std::fs::read_to_string(dir.join("modules.alias")) {
            for line in text.lines() {
                let mut parts = line.split_whitespace();
                if parts.next() == Some("alias") {
                    if let (Some(pattern), Some(module)) = (parts.next(), parts.next()) {
                        db.aliases.push((pattern.to_string(), norm_module(module)));
                    }
                }
            }
        }
        println!(
            "[init] module database: {} drivers available",
            db.paths.len()
        );
        db
    })
}

fn loaded_set() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    static LOADED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    LOADED.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

/// Load a module by name, dependencies first (from modules.dep).
/// Returns true if it is loaded afterwards (already-loaded counts).
pub fn load_module_named(name: &str) -> bool {
    load_module_named_result(name).is_ok()
}

/// Same, but with the failure reason (errno text) for diagnosis
/// (KVM probe: "module not loaded" alone does not say whether
/// BIOS locked VMX, a dependency is missing, etc.).
pub fn load_module_named_result(name: &str) -> Result<(), String> {
    fn inner(name: &str, depth: usize) -> Result<(), String> {
        let name = norm_module(name);
        if depth > 16 {
            return Err(format!("{name}: dependency depth exceeded"));
        }
        {
            let loaded = loaded_set().lock().unwrap();
            if loaded.contains(&name) {
                return Ok(());
            }
        }
        let db = module_db();
        let Some(path) = db.paths.get(&name).cloned() else {
            return Err(format!("{name}: not shipped in this image"));
        };
        if let Some(deps) = db.deps.get(&name).cloned() {
            for dep in deps {
                // Dependency failure is reported through the
                // parent module's own finit_module errno below,
                // but keep the first dep error for context.
                if let Err(e) = inner(&dep, depth + 1) {
                    eprintln!("[init] module dep {e}");
                }
            }
        }
        match load_module(&path) {
            Ok(()) => {
                loaded_set().lock().unwrap().insert(name);
                Ok(())
            }
            Err(e) => {
                let msg = format!(
                    "{name}: errno {} ({e})",
                    e.raw_os_error().unwrap_or(-1)
                );
                eprintln!("[init] module {msg}");
                Err(msg)
            }
        }
    }
    inner(name, 0)
}

/// Last kernel-log lines mentioning KVM (e.g. "kvm: disabled by
/// bios"), via klogctl(SYSLOG_ACTION_READ_ALL). Empty when the
/// log is unreadable or has nothing relevant.
pub fn kernel_log_kvm_lines() -> Vec<String> {
    extern "C" {
        fn syscall(num: u64, ...) -> isize;
    }
    const SYS_SYSLOG: u64 = 103;
    const SYSLOG_ACTION_READ_ALL: i32 = 3;
    let mut buf = vec![0u8; 256 * 1024];
    let n = unsafe {
        syscall(
            SYS_SYSLOG,
            SYSLOG_ACTION_READ_ALL,
            buf.as_mut_ptr(),
            buf.len() as i32,
        )
    };
    if n <= 0 {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf[..n as usize]);
    parse_kvm_log_lines(&text)
}

/// Pure parser for kernel_log_kvm_lines (unit-tested). Keeps the
/// last few lines that explain a KVM module/init failure.
pub fn parse_kvm_log_lines(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        // Strip the <priority> / timestamp prefix if present.
        let msg = line
            .split_once("] ")
            .map(|(_, rest)| rest)
            .unwrap_or(line)
            .trim();
        let low = msg.to_ascii_lowercase();
        if low.contains("kvm")
            && (low.contains("disabled")
                || low.contains("not supported")
                || low.contains("failed")
                || low.contains("error")
                || low.contains("bios")
                || low.contains("vmx")
                || low.contains("svm"))
            && !out.iter().any(|l: &String| l == msg)
        {
            out.push(msg.to_string());
        }
    }
    out.into_iter().rev().take(3).rev().collect()
}

/// Drivers we always want, regardless of modalias matching: filesystems,
/// block layer, USB host/storage (so devices can enumerate at all),
/// virtio transport, DHCP packet socket, USB keyboard, entropy.
pub fn load_core_modules() {
    let names = [
        "af_packet",  // raw packet socket for the DHCP client
        "virtio_pci", // QEMU virtio-blk / virtio-net transport
        "xhci_pci",
        "ehci_pci",
        "uhci_hcd",
        "ohci_pci", // USB host controllers
        "usb_storage",
        "uas", // USB disks
        "ahci",
        "ata_piix",
        "ata_generic",
        "sata_nv",
        "sata_sil",
        "sata_via",
        "pata_amd",
        "pata_via",
        "nvme",
        "virtio_blk",
        "virtio_scsi",
        "sd_mod",
        "sr_mod",
        "mmc_block",
        "sdhci_pci",
        "vfat",
        "ext4",
        "isofs", // ISO live/installer medium
        "udf",
        "loop", // Ventoy: mount the .iso file for the installer
        "exfat",
        "ntfs3",
        "nls_cp437",
        "nls_iso8859_1",
        "nls_utf8",
        "crc32c_cryptoapi",
        "usbhid",
        "hid_generic",
        "virtio_rng",
        "evdev",
        "psmouse",
        "mousedev", // GUI keyboard/mouse input
        "kvm",
        "kvm_intel",
        "kvm_amd", // hardware virtualization (R320: VT-x)
        "tun",
        "bridge",
        "vhost_net",
        "vhost", // future bridge networking
        "usbserial",
        "ftdi_sio",
        "cp210x",
        "ch341",
        "pl2303",
        "cdc_acm", // USB serial (guest passthrough later)
    ];
    let mut ok = 0;
    for name in names {
        if load_module_named(name) {
            ok += 1;
        }
    }
    println!("[init] core modules loaded ({ok}/{})", names.len());
}

/// Simple glob match ('*' and '?'), as used by modalias patterns.
fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut retry) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = pi;
            retry = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            retry += 1;
            ti = retry;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Scan every bus for device modaliases and load the matching drivers
/// (NICs, storage controllers, USB devices...). This is what makes the
/// image work on arbitrary PCs instead of only QEMU's default hardware.
/// Returns how many modules were newly loaded.
pub fn autoload_modalias() -> usize {
    let db = module_db();
    let before = loaded_set().lock().unwrap().len();
    let mut modaliases: Vec<String> = Vec::new();
    if let Ok(buses) = std::fs::read_dir("/sys/bus") {
        for bus in buses.flatten() {
            let devices = bus.path().join("devices");
            if let Ok(entries) = std::fs::read_dir(&devices) {
                for entry in entries.flatten() {
                    if let Ok(text) = std::fs::read_to_string(entry.path().join("modalias")) {
                        modaliases.push(text.trim().to_string());
                    }
                }
            }
        }
    }
    for modalias in &modaliases {
        for (pattern, module) in &db.aliases {
            // Cheap prefix filter before the full glob match.
            let prefix_len = pattern.find('*').unwrap_or(pattern.len()).min(12);
            if modalias.len() < prefix_len
                || !modalias[..prefix_len].eq_ignore_ascii_case(&pattern[..prefix_len])
            {
                continue;
            }
            if glob_match(
                &pattern.to_ascii_lowercase(),
                &modalias.to_ascii_lowercase(),
            ) {
                let already = loaded_set().lock().unwrap().contains(module);
                if !already && load_module_named(module) {
                    println!("[init] driver {module} loaded for {modalias}");
                }
            }
        }
    }
    loaded_set().lock().unwrap().len() - before
}

// ---------------------------------------------------------- persistence ----

pub const DATA_LABEL: &str = crate::brand::DATA_LABEL;
pub const ESP_LABEL: &str = crate::brand::ESP_LABEL;

pub struct Persistence {
    pub data: bool,
    pub live: bool,
}

pub fn live_mode_requested() -> bool {
    matches!(cmdline_token("yadoos.live").as_deref(), Some("1") | Some("true"))
}

/// Read a partition's filesystem label directly from its superblock
/// (no udev/blkid in this OS). Returns (label, fstype).
fn partition_label(dev: &Path) -> Option<(String, &'static str)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(dev).ok()?;
    let mut head = [0u8; 2048];
    let n = file.read(&mut head).ok()?;
    if n >= 512 {
        if &head[82..90] == b"FAT32   " {
            let label = String::from_utf8_lossy(&head[71..82]).trim().to_string();
            return Some((label, "vfat"));
        }
        if &head[54..62] == b"FAT16   " || &head[54..62] == b"FAT12   " {
            let label = String::from_utf8_lossy(&head[43..54]).trim().to_string();
            return Some((label, "vfat"));
        }
    }
    if n < 2048 {
        let _ = file.seek(SeekFrom::Start(1024));
        let _ = file.read(&mut head[1024..2048]);
    }
    if head[1024 + 56] == 0x53 && head[1024 + 57] == 0xef {
        let raw = &head[1024 + 120..1024 + 136];
        let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
        let label = String::from_utf8_lossy(&raw[..end]).trim().to_string();
        return Some((label, "ext4"));
    }
    // exFAT (Ventoy data partitions are usually exFAT): OEM name
    // at offset 3; the volume label lives in a directory entry,
    // so only the type is reported here.
    if n >= 11 && &head[3..11] == b"EXFAT   " {
        return Some((String::new(), "exfat"));
    }
    if n >= 11 && &head[3..11] == b"NTFS    " {
        return Some((String::new(), "ntfs3"));
    }
    // ISO9660 primary volume descriptor at sector 16 (32 KiB):
    // type 1, "CD001", volume identifier at +40 (32 bytes). This
    // identifies the live/installer CD or a DD-written hybrid
    // USB stick (ISO9660 starts at the beginning of the disk).
    let mut pvd = [0u8; 128];
    if file.seek(SeekFrom::Start(32768)).is_ok()
        && file.read_exact(&mut pvd).is_ok()
        && pvd[0] == 1
        && &pvd[1..6] == b"CD001"
    {
        let label = String::from_utf8_lossy(&pvd[40..72]).trim().to_string();
        return Some((label, "iso9660"));
    }
    None
}

/// Filesystem type of a block device from its superblock
/// ("vfat" | "ext4" | "exfat" | "iso9660" | "").
pub fn block_fstype(name: &str) -> &'static str {
    partition_label(&Path::new("/dev").join(name))
        .map(|(_, fstype)| fstype)
        .unwrap_or("")
}

fn scan_partitions() -> Vec<(std::path::PathBuf, String, &'static str)> {
    let mut found = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/block") {
        for entry in entries.flatten() {
            if !entry.path().join("partition").exists() {
                continue;
            }
            let dev = Path::new("/dev").join(entry.file_name());
            if let Some((label, fstype)) = partition_label(&dev) {
                if !label.is_empty() {
                    found.push((dev, label, fstype));
                }
            }
        }
    }
    found
}

/// Public partition scan for the installer/update code:
/// (device name, device path, filesystem label).
pub fn scan_partitions_pub() -> Vec<(String, String, String)> {
    scan_partitions()
        .into_iter()
        .map(|(dev, label, _)| {
            (
                dev.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                dev.to_string_lossy().into_owned(),
                label,
            )
        })
        .collect()
}

/// Scan whole disks *and* partitions (CD-ROMs and DD-written
/// hybrid USB sticks carry ISO9660 at offset 0, with no useful
/// partition): (device name, device path, label, fstype).
pub fn scan_block_labels_pub() -> Vec<(String, String, String, &'static str)> {
    let mut found = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/block") {
        let mut names: Vec<String> = entries
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names {
            if name.starts_with("loop")
                || name.starts_with("ram")
                || name.starts_with("dm-")
                || name.starts_with("zram")
            {
                continue;
            }
            let dev = Path::new("/dev").join(&name);
            if let Some((label, fstype)) = partition_label(&dev) {
                found.push((name, dev.to_string_lossy().into_owned(), label, fstype));
            }
        }
    }
    found
}

pub fn partition_label_of(name: &str) -> String {
    partition_label(&Path::new("/dev").join(name))
        .map(|(label, _)| label)
        .unwrap_or_default()
}

/// Parent whole-disk name for a partition device name
/// (sda2 -> sda, nvme0n1p2 -> nvme0n1, mmcblk0p2 -> mmcblk0).
pub fn parent_disk(part: &str) -> String {
    let name = part.trim_start_matches("/dev/");
    if let Some(idx) = name.rfind('p') {
        let (base, tail) = name.split_at(idx);
        if base
            .chars()
            .last()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
            && !tail[1..].is_empty()
            && tail[1..].chars().all(|c| c.is_ascii_digit())
        {
            return base.to_string();
        }
    }
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit());
    if base.is_empty() {
        name.to_string()
    } else {
        base.to_string()
    }
}

/// GPT disk GUID (text form) of a whole disk, read from the GPT
/// header. The installer stamps loader entries with
/// yadoos.disk=<guid> so persistence picks the right YADODATA
/// even while the USB boot disk is still attached.
pub fn disk_guid(disk: &str) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(Path::new("/dev").join(disk)).ok()?;
    file.seek(SeekFrom::Start(512)).ok()?;
    let mut head = [0u8; 92];
    file.read_exact(&mut head).ok()?;
    if &head[0..8] != b"EFI PART" {
        return None;
    }
    let b = &head[56..72];
    Some(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

/// Kernel command-line token value (yadoos.slot=a etc.).
pub fn cmdline_token(key: &str) -> Option<String> {
    let cmdline = std::fs::read_to_string("/proc/cmdline").ok()?;
    let prefix = format!("{key}=");
    cmdline
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix(&prefix).map(|v| v.to_string()))
}

/// Mount the persistent data partition (YADODATA, ext4) on /data,
/// found by filesystem label. Falls back to RAM (tmpfs) with a loud
/// warning: VMs/settings then do not survive reboot.
pub fn setup_persistence() -> Persistence {
    // ISO live mode: never adopt an installed disk's YADODATA
    // just because it is attached. /data is tmpfs and the GUI /
    // web GUI banner says so until the operator installs.
    if live_mode_requested() {
        eprintln!(
            "[init] ライブモード：再起動で消えます、インストールしてください (yadoos.live=1; /data is tmpfs)"
        );
        mount_fs(
            "tmpfs",
            "/data",
            "tmpfs",
            MS_NOSUID | MS_NODEV | MS_NOEXEC,
            Some("mode=755,size=75%"),
        );
        return Persistence {
            data: false,
            live: true,
        };
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(12);
    let want_guid = cmdline_token("yadoos.disk");
    let mut data_dev = None;
    let mut sole_fallback = None;
    loop {
        let mut candidates = Vec::new();
        for (dev, label, _fstype) in scan_partitions() {
            if label == DATA_LABEL {
                if let Some(guid) = &want_guid {
                    let name = dev.file_name().unwrap_or_default().to_string_lossy();
                    if disk_guid(&parent_disk(&name)).as_deref() == Some(guid.as_str()) {
                        data_dev = Some(dev);
                        break;
                    }
                    candidates.push(dev);
                } else {
                    data_dev = Some(dev);
                    break;
                }
            }
        }
        if candidates.len() == 1 {
            sole_fallback = candidates.into_iter().next();
        } else {
            sole_fallback = None;
        }
        if data_dev.is_some() || std::time::Instant::now() > deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    if data_dev.is_none() {
        if let (Some(guid), Some(dev)) = (&want_guid, sole_fallback) {
            // GUID mismatch but exactly one YADODATA exists
            // (disk replaced/cloned): use it with a loud warning
            // instead of silently discarding persistence. With
            // two or more candidates we refuse to guess.
            eprintln!(
                "[init] WARNING: yadoos.disk={guid} に一致する{DATA_LABEL}がありません。唯一の{DATA_LABEL} {} を使用します（別ディスクのデータの可能性があります）",
                dev.display()
            );
            data_dev = Some(dev);
        }
    }
    let mut result = Persistence {
        data: false,
        live: false,
    };
    match &data_dev {
        Some(dev) => {
            let dev = dev.to_string_lossy().into_owned();
            let flags = MS_NOSUID | MS_NODEV | MS_NOEXEC;
            if mount_fs(&dev, "/data", "ext4", flags, None) {
                result.data = true;
                println!("[init] data: {dev} ({DATA_LABEL}) mounted on /data (persistent)");
            }
        }
        None => {}
    }
    if !result.data {
        eprintln!("[init] WARNING: no {DATA_LABEL} partition found; /data is RAM only (VMs will not persist). VM作成にはWeb/GUIでの確認が必要です");
        mount_fs(
            "tmpfs",
            "/data",
            "tmpfs",
            MS_NOSUID | MS_NODEV | MS_NOEXEC,
            Some("mode=755,size=75%"),
        );
    }
    result
}

// -------------------------------------------------------------- ifreq ------

const SIOCGIFFLAGS: u64 = 0x8913;
const SIOCSIFFLAGS: u64 = 0x8914;
const SIOCSIFADDR: u64 = 0x8916;
const SIOCSIFNETMASK: u64 = 0x891c;
const SIOCGIFHWADDR: u64 = 0x8927;
const SIOCGIFINDEX: u64 = 0x8933;
const SIOCADDRT: u64 = 0x890b;
const IFF_UP: i16 = 0x1;
const IFF_RUNNING: i16 = 0x40;

/// UDP socket with SO_BINDTODEVICE set before bind, so it can
/// never receive/send on another interface even briefly.
pub fn udp_bind_device(iface: &str, port: u16) -> Result<std::net::UdpSocket, String> {
    let fd = unsafe { socket(2, 2, 0) };
    if fd < 0 {
        return Err(format!("socket: {}", io::Error::last_os_error()));
    }
    let sock = unsafe {
        use std::os::unix::io::FromRawFd;
        std::net::UdpSocket::from_raw_fd(fd)
    };
    let one: c_int = 1;
    unsafe {
        setsockopt(fd, 1, 2, &one as *const c_int as *const c_void, 4);
        setsockopt(fd, 1, 6, &one as *const c_int as *const c_void, 4);
        let mut name = iface.as_bytes().to_vec();
        name.push(0);
        let rc = setsockopt(
            fd,
            1,  // SOL_SOCKET
            25, // SO_BINDTODEVICE
            name.as_ptr() as *const c_void,
            name.len() as c_uint,
        );
        if rc < 0 {
            return Err(format!(
                "SO_BINDTODEVICE {iface}: {}",
                io::Error::last_os_error()
            ));
        }
    }
    // sockaddr_in for 0.0.0.0:port (device binding above does
    // the real interface selection).
    let mut addr = [0u8; 16];
    addr[0] = 2; // AF_INET (little-endian u16)
    addr[2..4].copy_from_slice(&port.to_be_bytes());
    let rc = unsafe { bind(fd, addr.as_ptr() as *const c_void, 16) };
    if rc < 0 {
        return Err(format!(
            "bind {iface}:{port}: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(sock)
}

fn udp_socket() -> io::Result<i32> {
    let fd = unsafe {
        socket(2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0)
    };
    if fd < 0 {
        Err(errno())
    } else {
        Ok(fd)
    }
}

fn ifreq(iface: &str) -> [u8; 40] {
    let mut req = [0u8; 40];
    let name = iface.as_bytes();
    let n = name.len().min(15);
    req[..n].copy_from_slice(&name[..n]);
    req
}

fn ioctl_ifreq(fd: i32, request: u64, req: &mut [u8; 40]) -> io::Result<()> {
    let rc = unsafe { ioctl(fd, request, req.as_mut_ptr()) };
    if rc < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn iface_down(iface: &str) -> io::Result<()> {
    let fd = udp_socket()?;
    let mut req = ifreq(iface);
    let r = (|| {
        ioctl_ifreq(fd, SIOCGIFFLAGS, &mut req)?;
        let flags = i16::from_ne_bytes([req[16], req[17]]) & !IFF_UP;
        req[16..18].copy_from_slice(&flags.to_ne_bytes());
        ioctl_ifreq(fd, SIOCSIFFLAGS, &mut req)
    })();
    unsafe { close(fd) };
    r
}

pub fn iface_up(iface: &str) -> io::Result<()> {
    let fd = udp_socket()?;
    let mut req = ifreq(iface);
    let r = (|| {
        ioctl_ifreq(fd, SIOCGIFFLAGS, &mut req)?;
        let flags = i16::from_ne_bytes([req[16], req[17]]) | IFF_UP | IFF_RUNNING;
        req[16..18].copy_from_slice(&flags.to_ne_bytes());
        ioctl_ifreq(fd, SIOCSIFFLAGS, &mut req)
    })();
    unsafe { close(fd) };
    r
}

pub fn iface_mac(iface: &str) -> io::Result<[u8; 6]> {
    let fd = udp_socket()?;
    let mut req = ifreq(iface);
    let r = ioctl_ifreq(fd, SIOCGIFHWADDR, &mut req);
    unsafe { close(fd) };
    r?;
    Ok(req[18..24].try_into().unwrap())
}

pub fn iface_index(iface: &str) -> io::Result<i32> {
    let fd = udp_socket()?;
    let mut req = ifreq(iface);
    let r = ioctl_ifreq(fd, SIOCGIFINDEX, &mut req);
    unsafe { close(fd) };
    r?;
    Ok(i32::from_ne_bytes(req[16..20].try_into().unwrap()))
}

fn set_iface_addr(iface: &str, request: u64, addr: [u8; 4]) -> io::Result<()> {
    let fd = udp_socket()?;
    let mut req = ifreq(iface);
    // sockaddr_in at offset 16: family(2) port(2) addr(4)
    req[16..18].copy_from_slice(&2u16.to_ne_bytes());
    req[20..24].copy_from_slice(&addr);
    let r = ioctl_ifreq(fd, request, &mut req);
    unsafe { close(fd) };
    r
}

/// Bring up loopback (127.0.0.1/8). Required for the FastCGI workers,
/// which listen on 127.0.0.1; without it bind fails with EADDRNOTAVAIL.
pub fn loopback_up() {
    let r = (|| -> io::Result<()> {
        set_iface_addr("lo", SIOCSIFADDR, [127, 0, 0, 1])?;
        set_iface_addr("lo", SIOCSIFNETMASK, [255, 0, 0, 0])?;
        iface_up("lo")
    })();
    match r {
        Ok(()) => println!("[net] loopback lo is up (127.0.0.1)"),
        Err(e) => eprintln!("[net] loopback bring-up failed: {e} (FastCGI may fall back to CGI)"),
    }
}

pub fn add_default_route(iface: &str, gateway: [u8; 4]) -> io::Result<()> {
    // Replace, never accumulate: a stale default via a dead NIC
    // used to survive because EEXIST was treated as success.
    for r in list_routes().iter().filter(|r| r.dest == [0, 0, 0, 0]) {
        if !(r.iface == iface && r.gateway == gateway) {
            let _ = route_ioctl(SIOCDELRT, &r.iface, r.dest, r.gateway, r.mask);
        }
    }
    // struct rtentry (x86_64): see <linux/route.h>. 120 bytes.
    let mut rt = [0u8; 120];
    let put_sockaddr = |rt: &mut [u8; 120], off: usize, addr: [u8; 4]| {
        rt[off..off + 2].copy_from_slice(&2u16.to_ne_bytes()); // AF_INET
        rt[off + 4..off + 8].copy_from_slice(&addr);
    };
    put_sockaddr(&mut rt, 8, [0, 0, 0, 0]); // rt_dst
    put_sockaddr(&mut rt, 24, gateway); // rt_gateway
    put_sockaddr(&mut rt, 40, [0, 0, 0, 0]); // rt_genmask
    let flags: u16 = 0x0001 | 0x0002; // RTF_UP | RTF_GATEWAY
    rt[56..58].copy_from_slice(&flags.to_ne_bytes());
    let dev = cstr(iface);
    rt[88..96].copy_from_slice(&(dev.as_ptr() as u64).to_ne_bytes()); // rt_dev
    let fd = udp_socket()?;
    let rc = unsafe { ioctl(fd, SIOCADDRT, rt.as_mut_ptr()) };
    let r = if rc < 0 { Err(errno()) } else { Ok(()) };
    unsafe { close(fd) };
    // EEXIST (route already there, e.g. after DHCP renewal) is fine.
    match r {
        Err(e) if e.raw_os_error() == Some(17) => Ok(()),
        other => other,
    }
}

#[derive(Debug, Clone)]
pub struct Lease {
    pub addr: [u8; 4],
    pub mask: [u8; 4],
    pub gateway: Option<[u8; 4]>,
    pub dns: Vec<[u8; 4]>,
    pub lease_secs: u32,
}

/// Sanity-check a DHCP lease before it touches the host config
/// (audit v0.5.3 B-M4): a rogue/broken server must not park the
/// host on 0.0.0.0, a broadcast address, a non-contiguous mask or
/// an off-subnet gateway.
pub fn validate_lease(lease: &Lease) -> Result<(), String> {
    let addr = u32::from_be_bytes(lease.addr);
    let mask = u32::from_be_bytes(lease.mask);
    if addr == 0 || addr == u32::MAX {
        return Err(format!("DHCPアドレスが異常です: {}", fmt_ip(lease.addr)));
    }
    let first = lease.addr[0];
    if first == 0 || first == 127 || first >= 224 {
        return Err(format!("DHCPアドレスが異常です: {}", fmt_ip(lease.addr)));
    }
    // Contiguous mask with a usable host range (/1../30).
    let prefix = mask.count_ones();
    if !(1..=30).contains(&prefix) || mask != u32::MAX << (32 - prefix) {
        return Err(format!("DHCPネットマスクが異常です: {}", fmt_ip(lease.mask)));
    }
    let network = addr & mask;
    let broadcast = network | !mask;
    if addr == network || addr == broadcast {
        return Err(format!(
            "DHCPアドレスがネットワーク/ブロードキャストです: {}",
            fmt_ip(lease.addr)
        ));
    }
    if let Some(gw) = lease.gateway {
        let gw32 = u32::from_be_bytes(gw);
        if gw32 == 0 || gw32 == addr || gw32 & mask != network || gw32 == network || gw32 == broadcast {
            return Err(format!("DHCPゲートウェイが異常です: {}", fmt_ip(gw)));
        }
    }
    Ok(())
}

fn dns_sane(d: [u8; 4]) -> bool {
    d != [0, 0, 0, 0] && d != [255, 255, 255, 255] && d[0] != 0 && d[0] < 224
}

pub fn apply_lease(iface: &str, lease: &Lease) -> io::Result<()> {
    validate_lease(lease).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    // Remember the previous address so a half-applied lease can be
    // rolled back instead of leaving addr-without-route behind.
    let prev = iface_addr(iface);
    let apply = |iface: &str, lease: &Lease| -> io::Result<()> {
        set_iface_addr(iface, SIOCSIFADDR, lease.addr)?;
        set_iface_addr(iface, SIOCSIFNETMASK, lease.mask)?;
        iface_up(iface)?;
        if let Some(gw) = lease.gateway {
            add_default_route(iface, gw).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("デフォルトルート {} の設定に失敗しました: {e}", fmt_ip(gw)),
                )
            })?;
        }
        Ok(())
    };
    if let Err(e) = apply(iface, lease) {
        if let Some((paddr, pmask)) = prev {
            let _ = set_iface_addr(iface, SIOCSIFADDR, paddr);
            let _ = set_iface_addr(iface, SIOCSIFNETMASK, pmask);
        }
        return Err(e);
    }
    set_arp_guards();
    gratuitous_arp(iface, lease.addr);
    // Always rewrite resolv.conf: stale nameservers from a previous
    // network must not survive a lease without DNS.
    let mut text = String::new();
    for d in lease.dns.iter().filter(|d| dns_sane(**d)) {
        text.push_str(&format!("nameserver {}\n", fmt_ip(*d)));
    }
    if text.is_empty() {
        text.push_str("# no DNS servers in current lease\n");
    }
    let _ = std::fs::write("/etc/resolv.conf", text);
    Ok(())
}

pub fn fmt_ip(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

pub fn iface_has_carrier(iface: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{iface}/carrier"))
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

pub fn list_interfaces() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n != "lo")
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// Choose the interface to serve on: wait for drivers/USB NICs to appear,
/// bring everything up, then prefer an interface that actually has link
/// (carrier) over e.g. an unplugged onboard port. Falls back to the first.
pub fn find_interface() -> Option<String> {
    let mut names = Vec::new();
    for _ in 0..100 {
        names = list_interfaces();
        if !names.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if names.is_empty() {
        return None;
    }
    if names.len() > 1 {
        println!("[net] interfaces found: {}", names.join(", "));
        for name in &names {
            let _ = iface_up(name);
        }
        // Autonegotiation (USB NICs especially) can take seconds;
        // picking names[0] after 1.2s chose a dead onboard port on
        // real hardware while the CM648 was still negotiating.
        for _ in 0..30 {
            for name in &names {
                let carrier = std::fs::read_to_string(format!("/sys/class/net/{name}/carrier"))
                    .map(|s| s.trim() == "1")
                    .unwrap_or(false);
                if carrier {
                    println!("[net] {name} has link; using it");
                    return Some(name.clone());
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        println!("[net] no interface reports link yet; using {}", names[0]);
    }
    names.into_iter().next()
}

// ---------------------------------------------------------------- DHCP -----

const ETH_P_IP: u16 = 0x0800;

#[repr(C)]
struct SockaddrLl {
    family: u16,
    protocol: u16, // network byte order
    ifindex: i32,
    hatype: u16,
    pkttype: u8,
    halen: u8,
    addr: [u8; 8],
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn dhcp_packet(
    mac: [u8; 6],
    xid: u32,
    msg_type: u8,
    requested: Option<[u8; 4]>,
    server: Option<[u8; 4]>,
) -> Vec<u8> {
    // BOOTP/DHCP payload, 300 bytes minimum-ish
    let mut p = vec![0u8; 300];
    p[0] = 1; // op: BOOTREQUEST
    p[1] = 1; // htype: Ethernet
    p[2] = 6; // hlen
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast flag
    p[28..34].copy_from_slice(&mac);
    p[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie
    let mut o = 240;
    let opt = |p: &mut Vec<u8>, o: &mut usize, code: u8, data: &[u8]| {
        p[*o] = code;
        p[*o + 1] = data.len() as u8;
        p[*o + 2..*o + 2 + data.len()].copy_from_slice(data);
        *o += 2 + data.len();
    };
    opt(&mut p, &mut o, 53, &[msg_type]); // DHCP message type
    opt(
        &mut p,
        &mut o,
        61,
        &[1, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]],
    ); // client id
    if let Some(ip) = requested {
        opt(&mut p, &mut o, 50, &ip); // requested IP
    }
    if let Some(srv) = server {
        opt(&mut p, &mut o, 54, &srv); // server identifier
    }
    // parameter request list: mask, router, DNS, lease time
    opt(&mut p, &mut o, 55, &[1, 3, 6, 51]);
    opt(&mut p, &mut o, 12, crate::brand::HOSTNAME.as_bytes()); // hostname
    p[o] = 255; // end
    p.truncate(o + 1);
    if p.len() < 300 {
        p.resize(300, 0);
    }
    p
}

fn build_frame(mac: [u8; 6], payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let ip_len = 20 + udp_len;
    let mut f = Vec::with_capacity(14 + ip_len);
    f.extend_from_slice(&[0xff; 6]); // dst broadcast
    f.extend_from_slice(&mac);
    f.extend_from_slice(&ETH_P_IP.to_be_bytes());
    let ip_start = f.len();
    f.extend_from_slice(&[0x45, 0]); // version/IHL, TOS
    f.extend_from_slice(&(ip_len as u16).to_be_bytes());
    f.extend_from_slice(&[0, 0, 0x40, 0]); // id, flags DF
    f.extend_from_slice(&[64, 17]); // TTL, UDP
    f.extend_from_slice(&[0, 0]); // checksum placeholder
    f.extend_from_slice(&[0, 0, 0, 0]); // src 0.0.0.0
    f.extend_from_slice(&[255, 255, 255, 255]); // dst broadcast
    let csum = checksum(&f[ip_start..ip_start + 20]);
    f[ip_start + 10..ip_start + 12].copy_from_slice(&csum.to_be_bytes());
    f.extend_from_slice(&68u16.to_be_bytes()); // UDP src port
    f.extend_from_slice(&67u16.to_be_bytes()); // UDP dst port
    f.extend_from_slice(&(udp_len as u16).to_be_bytes());
    f.extend_from_slice(&[0, 0]); // UDP checksum 0 = unused (legal for IPv4)
    f.extend_from_slice(payload);
    f
}

struct DhcpReply {
    msg_type: u8,
    yiaddr: [u8; 4],
    mask: [u8; 4],
    gateway: Option<[u8; 4]>,
    dns: Vec<[u8; 4]>,
    server: Option<[u8; 4]>,
    lease_secs: u32,
}

fn parse_frame(frame: &[u8], xid: u32, mac: [u8; 6]) -> Option<DhcpReply> {
    if frame.len() < 14 + 20 + 8 + 240 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETH_P_IP {
        return None;
    }
    let ip = &frame[14..];
    if ip[0] >> 4 != 4 || ip[9] != 17 {
        return None;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ip.len() < ihl + 8 {
        return None;
    }
    let udp = &ip[ihl..];
    if u16::from_be_bytes([udp[2], udp[3]]) != 68 {
        return None;
    }
    let p = &udp[8..];
    if p.len() < 240 || p[0] != 2 {
        return None; // BOOTREPLY only
    }
    // Ethernet hardware type, 6-byte address, and the reply must be
    // addressed to *our* MAC (chaddr), not a neighbour's lease.
    if p[1] != 1 || p[2] != 6 || p[28..34] != mac {
        return None;
    }
    if u32::from_be_bytes(p[4..8].try_into().unwrap()) != xid {
        return None;
    }
    if p[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let mut reply = DhcpReply {
        msg_type: 0,
        yiaddr: p[16..20].try_into().unwrap(),
        mask: [255, 255, 255, 0],
        gateway: None,
        dns: Vec::new(),
        server: None,
        lease_secs: 3600,
    };
    let mut o = 240;
    while o + 1 < p.len() {
        let code = p[o];
        if code == 255 {
            break;
        }
        if code == 0 {
            o += 1;
            continue;
        }
        let len = p[o + 1] as usize;
        if o + 2 + len > p.len() {
            break;
        }
        let data = &p[o + 2..o + 2 + len];
        match code {
            53 if len >= 1 => reply.msg_type = data[0],
            1 if len >= 4 => reply.mask = data[..4].try_into().unwrap(),
            3 if len >= 4 => reply.gateway = Some(data[..4].try_into().unwrap()),
            6 => {
                for chunk in data.chunks_exact(4) {
                    reply.dns.push(chunk.try_into().unwrap());
                }
            }
            51 if len >= 4 => reply.lease_secs = u32::from_be_bytes(data[..4].try_into().unwrap()),
            54 if len >= 4 => reply.server = Some(data[..4].try_into().unwrap()),
            _ => {}
        }
        o += 2 + len;
    }
    Some(reply)
}

/// One full DISCOVER/OFFER/REQUEST/ACK exchange over a raw packet socket.
/// Raw frames are required because we have no IP address yet.
pub fn dhcp_acquire(iface: &str, timeout: Duration) -> io::Result<Lease> {
    let mac = iface_mac(iface)?;
    let ifindex = iface_index(iface)?;
    iface_up(iface)?;

    let fd = unsafe {
        socket(
            17, /* AF_PACKET */
            3,  /* SOCK_RAW */
            ETH_P_IP.to_be() as c_int,
        )
    };
    if fd < 0 {
        return Err(errno());
    }
    let result = dhcp_exchange(fd, mac, ifindex, timeout);
    unsafe { close(fd) };
    result
}

fn dhcp_exchange(fd: i32, mac: [u8; 6], ifindex: i32, timeout: Duration) -> io::Result<Lease> {
    let bind_addr = SockaddrLl {
        family: 17,
        protocol: ETH_P_IP.to_be(),
        ifindex,
        hatype: 0,
        pkttype: 0,
        halen: 6,
        addr: [mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0, 0],
    };
    if unsafe {
        bind(
            fd,
            &bind_addr as *const _ as *const c_void,
            std::mem::size_of::<SockaddrLl>() as u32,
        )
    } < 0
    {
        return Err(errno());
    }
    // SO_RCVTIMEO
    let tv = [timeout.as_secs() as i64, timeout.subsec_micros() as i64];
    unsafe {
        setsockopt(
            fd,
            1,  /* SOL_SOCKET */
            20, /* SO_RCVTIMEO */
            tv.as_ptr() as *const c_void,
            16,
        );
    }

    let xid = {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u32)
            .unwrap_or(0x1234_5678);
        t ^ (std::process::id() << 16) ^ 0x7068_7000 // "php\0"
    };

    let send =
        |msg_type: u8, requested: Option<[u8; 4]>, server: Option<[u8; 4]>| -> io::Result<()> {
            let payload = dhcp_packet(mac, xid, msg_type, requested, server);
            let frame = build_frame(mac, &payload);
            let dest = SockaddrLl {
                family: 17,
                protocol: ETH_P_IP.to_be(),
                ifindex,
                hatype: 0,
                pkttype: 0,
                halen: 6,
                addr: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0],
            };
            let rc = unsafe {
                sendto(
                    fd,
                    frame.as_ptr() as *const c_void,
                    frame.len(),
                    0,
                    &dest as *const _ as *const c_void,
                    std::mem::size_of::<SockaddrLl>() as u32,
                )
            };
            if rc < 0 {
                Err(errno())
            } else {
                Ok(())
            }
        };

    let wait_for = |want: u8| -> io::Result<DhcpReply> {
        let deadline = std::time::Instant::now() + timeout;
        let mut buf = vec![0u8; 2048];
        loop {
            let rc = unsafe {
                recvfrom(
                    fd,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if rc < 0 {
                return Err(errno());
            }
            if let Some(reply) = parse_frame(&buf[..rc as usize], xid, mac) {
                if reply.msg_type == want {
                    return Ok(reply);
                }
                if reply.msg_type == 6 {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "DHCP NAK"));
                }
            }
            if std::time::Instant::now() > deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "DHCP timeout"));
            }
        }
    };

    send(1, None, None)?; // DISCOVER
    let offer = wait_for(2)?; // OFFER
    send(3, Some(offer.yiaddr), offer.server)?; // REQUEST
    let ack = wait_for(5)?; // ACK
    let lease = Lease {
        addr: ack.yiaddr,
        mask: ack.mask,
        gateway: ack.gateway.or(offer.gateway),
        dns: if ack.dns.is_empty() {
            offer.dns
        } else {
            ack.dns
        },
        lease_secs: ack.lease_secs.min(7 * 24 * 3600),
    };
    validate_lease(&lease)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(lease)
}

// ------------------------------------------------------------- misc --------

pub fn kill_pid(pid: u32, sig: i32) {
    unsafe { kill(pid as c_int, sig) };
}

/// Exit statuses of children the reaper collected before their owner
/// could wait() on them (pid -> raw wait status). Callers need
/// the real mkfs exit code, so it looks here on ECHILD.
static REAPED: std::sync::Mutex<Option<std::collections::HashMap<i32, i32>>> =
    std::sync::Mutex::new(None);

pub fn reaped_status(pid: i32) -> Option<i32> {
    REAPED.lock().unwrap().as_mut()?.remove(&pid)
}

/// PID 1 must reap orphaned grandchildren (QEMU may fork helpers).
/// Children we spawn ourselves are also reaped here; callers
/// tolerate wait() failing and consult reaped_status().
pub fn spawn_reaper() {
    std::thread::spawn(|| loop {
        let mut status: c_int = 0;
        let rc = unsafe { waitpid(-1, &mut status, 0) };
        if rc <= 0 {
            std::thread::sleep(Duration::from_millis(200));
        } else {
            let mut guard = REAPED.lock().unwrap();
            let map = guard.get_or_insert_with(Default::default);
            if map.len() > 256 {
                map.clear();
            }
            map.insert(rc, status);
        }
    });
}

// ------------------------------------------------------- power actions ----

const SYS_REBOOT: u64 = 169;
const LINUX_REBOOT_MAGIC1: u64 = 0xfee1_dead;
const LINUX_REBOOT_MAGIC2: u64 = 672274793;
const RB_AUTOBOOT: u64 = 0x0123_4567;
const RB_POWER_OFF: u64 = 0x4321_fedc;

pub fn sync_disks() {
    unsafe { sync() };
}

/// Reboot via reboot(2). Only returns on failure.
pub fn reboot() -> io::Error {
    unsafe {
        syscall(
            SYS_REBOOT,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            RB_AUTOBOOT,
            0 as *const c_void,
        );
    }
    errno()
}

/// Power off via reboot(2). Only returns on failure.
pub fn poweroff() -> io::Error {
    unsafe {
        syscall(
            SYS_REBOOT,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            RB_POWER_OFF,
            0 as *const c_void,
        );
    }
    errno()
}

// ---------------------------------------------------------- scheduling ----

extern "C" {
    fn setpriority(which: c_int, who: c_int, prio: c_int) -> c_int;
    fn gettid() -> c_int;
}

/// Set the calling thread's nice value. GUI/Web threads run at +10 so
/// rendering and HTTP work can never starve guest VMs.
pub fn set_thread_nice(nice: i32) {
    unsafe {
        setpriority(0 /* PRIO_PROCESS */, gettid(), nice)
    };
}

/// Set a child process's nice value.
pub fn set_pid_nice(pid: u32, nice: i32) {
    unsafe {
        setpriority(0 /* PRIO_PROCESS */, pid as c_int, nice)
    };
}

extern "C" {
    fn sched_setaffinity(pid: c_int, size: usize, mask: *const u8) -> c_int;
    fn sched_setscheduler(pid: c_int, policy: c_int, param: *const SchedParam) -> c_int;
}

#[repr(C)]
struct SchedParam {
    sched_priority: c_int,
}

/// Pin a thread (tid; 0 = self) to the given host cores.
pub fn set_affinity(tid: u32, cores: &[usize]) -> Result<(), String> {
    if cores.is_empty() {
        return Err("ピン留めコアが空です".into());
    }
    let mut mask = [0u8; 128]; // CPU_SETSIZE 1024 bits
    for &core in cores {
        if core >= 1024 {
            return Err(format!("コア番号が大きすぎます: {core}"));
        }
        mask[core / 8] |= 1 << (core % 8);
    }
    let rc = unsafe { sched_setaffinity(tid as c_int, mask.len(), mask.as_ptr()) };
    if rc != 0 {
        return Err(format!(
            "sched_setaffinity失敗 (tid {tid}): errno {}",
            errno()
        ));
    }
    Ok(())
}

/// SCHED_FIFO for a thread, priority capped at 10 so a runaway
/// guest can never starve the host's own critical threads.
pub fn set_sched_fifo(tid: u32, priority: i32) -> Result<(), String> {
    let param = SchedParam {
        sched_priority: priority.clamp(1, 10),
    };
    let rc = unsafe {
        sched_setscheduler(tid as c_int, 1 /* SCHED_FIFO */, &param)
    };
    if rc != 0 {
        return Err(format!(
            "sched_setscheduler失敗 (tid {tid}): errno {}",
            errno()
        ));
    }
    Ok(())
}

// ------------------------------------------- bridge / tap / vlan (v0.4.0) ----
//
// Bridge creation/enslaving uses the classic bridge ioctls; link
// deletion, master assignment and VLAN sub-interfaces use rtnetlink
// directly (no iproute2 in this OS). TAP devices for bridged guests
// are created persistent and enslaved before QEMU starts, so QEMU
// just opens the named tap (script=no) - no bridge helper needed.

const SIOCGIFADDR: u64 = 0x8915;
const SIOCGIFNETMASK: u64 = 0x891b;
const SIOCSIFHWADDR: u64 = 0x8924;
const SIOCBRADDBR: u64 = 0x89a0;
const SIOCBRDELBR: u64 = 0x89a1;
const SIOCBRADDIF: u64 = 0x89a2;
const SIOCBRDELIF: u64 = 0x89a3;

/// Current IPv4 address + netmask of an interface, if any.
pub fn iface_addr(iface: &str) -> Option<([u8; 4], [u8; 4])> {
    let fd = udp_socket().ok()?;
    let mut req = ifreq(iface);
    let r = ioctl_ifreq(fd, SIOCGIFADDR, &mut req);
    let addr: [u8; 4] = req[20..24].try_into().unwrap();
    let mut req2 = ifreq(iface);
    let r2 = ioctl_ifreq(fd, SIOCGIFNETMASK, &mut req2);
    let mask: [u8; 4] = req2[20..24].try_into().unwrap();
    unsafe { close(fd) };
    if r.is_err() || r2.is_err() || addr == [0, 0, 0, 0] {
        None
    } else {
        Some((addr, mask))
    }
}

pub fn clear_iface_addr(iface: &str) -> io::Result<()> {
    set_iface_addr(iface, SIOCSIFADDR, [0, 0, 0, 0])
}

pub fn set_iface_mac(iface: &str, mac: [u8; 6]) -> io::Result<()> {
    let fd = udp_socket()?;
    let mut req = ifreq(iface);
    req[16..18].copy_from_slice(&1u16.to_ne_bytes()); // ARPHRD_ETHER
    req[18..24].copy_from_slice(&mac);
    let r = ioctl_ifreq(fd, SIOCSIFHWADDR, &mut req);
    unsafe { close(fd) };
    r
}

fn bridge_ioctl(request: u64, bridge: &str, iface: Option<&str>) -> io::Result<()> {
    let fd = udp_socket()?;
    let mut req = ifreq(bridge);
    if let Some(iface) = iface {
        let idx = iface_index(iface)?;
        req[16..20].copy_from_slice(&idx.to_ne_bytes());
    }
    let r = ioctl_ifreq(fd, request, &mut req);
    unsafe { close(fd) };
    r
}

pub fn bridge_create(name: &str) -> io::Result<()> {
    match bridge_ioctl(SIOCBRADDBR, name, None) {
        Err(e) if e.raw_os_error() == Some(17) => Ok(()), // EEXIST
        other => other,
    }
}

pub fn bridge_delete(name: &str) -> io::Result<()> {
    bridge_ioctl(SIOCBRDELBR, name, None)
}

pub fn bridge_add_if(bridge: &str, iface: &str) -> io::Result<()> {
    match bridge_ioctl(SIOCBRADDIF, bridge, Some(iface)) {
        Err(e) if e.raw_os_error() == Some(17) => Ok(()),
        other => other,
    }
}

pub fn bridge_del_if(bridge: &str, iface: &str) -> io::Result<()> {
    bridge_ioctl(SIOCBRDELIF, bridge, Some(iface))
}

/// Default gateway from /proc/net/route (little-endian hex).
pub fn default_gateway() -> Option<([u8; 4], String)> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 3 && f[1] == "00000000" && f[2] != "00000000" {
            let v = u32::from_str_radix(f[2], 16).ok()?;
            return Some((v.to_le_bytes(), f[0].to_string()));
        }
    }
    None
}


// ------------------------------------------- stale-IP cleanup (v0.5.3) ----
// Real-hardware bug (2026-12-18): boot picked link-down eth0, DHCP
// failed, fallback static 10.0.2.15/24 + default route were applied
// to the dead port. The CM648 (eth2) later got 10.0.2.30/21 by DHCP,
// but the /24 connected route via eth0 beat the /21 via eth2 for
// replies to the LAN, and add_default_route treated the existing
// default (via eth0) as EEXIST-ok. Ping to the shown IP never
// returned. Policy now: one active host interface; link-down
// interfaces hold no address and no routes.

const SIOCDELRT: u64 = 0x890c;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteEntry {
    pub iface: String,
    pub dest: [u8; 4],
    pub gateway: [u8; 4],
    pub mask: [u8; 4],
    pub metric: u32,
}

/// Parse /proc/net/route text (pure, unit-tested).
pub fn parse_routes(text: &str) -> Vec<RouteEntry> {
    let hex = |s: &str| u32::from_str_radix(s, 16).ok().map(|v| v.to_le_bytes());
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 8 {
                return None;
            }
            Some(RouteEntry {
                iface: f[0].to_string(),
                dest: hex(f[1])?,
                gateway: hex(f[2])?,
                mask: hex(f[7])?,
                metric: f[6].parse().unwrap_or(0),
            })
        })
        .collect()
}

pub fn list_routes() -> Vec<RouteEntry> {
    std::fs::read_to_string("/proc/net/route")
        .map(|t| parse_routes(&t))
        .unwrap_or_default()
}

fn route_ioctl(request: u64, iface: &str, dest: [u8; 4], gw: [u8; 4], mask: [u8; 4]) -> io::Result<()> {
    let mut rt = [0u8; 120];
    let put = |rt: &mut [u8; 120], off: usize, addr: [u8; 4]| {
        rt[off..off + 2].copy_from_slice(&2u16.to_ne_bytes());
        rt[off + 4..off + 8].copy_from_slice(&addr);
    };
    put(&mut rt, 8, dest);
    put(&mut rt, 24, gw);
    put(&mut rt, 40, mask);
    let flags: u16 = if gw == [0, 0, 0, 0] { 0x0001 } else { 0x0001 | 0x0002 };
    rt[56..58].copy_from_slice(&flags.to_ne_bytes());
    let dev = cstr(iface);
    rt[88..96].copy_from_slice(&(dev.as_ptr() as u64).to_ne_bytes());
    let fd = udp_socket()?;
    let rc = unsafe { ioctl(fd, request, rt.as_mut_ptr()) };
    let r = if rc < 0 { Err(errno()) } else { Ok(()) };
    unsafe { close(fd) };
    r
}

/// Delete every route bound to `iface` (connected + default).
pub fn delete_routes_for(iface: &str) -> usize {
    let mut n = 0;
    for r in list_routes().iter().filter(|r| r.iface == iface) {
        if route_ioctl(SIOCDELRT, iface, r.dest, r.gateway, r.mask).is_ok() {
            n += 1;
        }
    }
    n
}

/// Remove address + routes from an interface that must not answer
/// (link down, or superseded by the single active interface).
pub fn clear_iface_config(iface: &str) {
    let had = iface_addr(iface);
    let routes = delete_routes_for(iface);
    let _ = clear_iface_addr(iface);
    if let Some((ip, _)) = had {
        crate::state::log_line(format!(
            "[net] {iface} の古いIP {} と経路{routes}件を削除（リンク無し/非アクティブ）",
            fmt_ip(ip)
        ));
    }
}

/// ARP flux guards: only answer ARP for an address on the interface
/// it belongs to, announce with the outgoing interface's address.
pub fn set_arp_guards() {
    for (path, val) in [
        ("/proc/sys/net/ipv4/conf/all/arp_ignore", "1"),
        ("/proc/sys/net/ipv4/conf/all/arp_announce", "2"),
        ("/proc/sys/net/ipv4/conf/default/arp_ignore", "1"),
        ("/proc/sys/net/ipv4/conf/default/arp_announce", "2"),
        ("/proc/sys/net/ipv4/conf/all/rp_filter", "2"),
    ] {
        let _ = std::fs::write(path, val);
    }
}

/// Gratuitous ARP so switches/peers relearn where the active IP lives.
pub fn gratuitous_arp(iface: &str, ip: [u8; 4]) {
    let (Ok(mac), Ok(ifindex)) = (iface_mac(iface), iface_index(iface)) else {
        return;
    };
    let fd = unsafe { socket(17, 3, (0x0806u16).to_be() as c_int) }; // AF_PACKET/SOCK_RAW/ARP
    if fd < 0 {
        return;
    }
    let mut frame = [0u8; 42];
    frame[0..6].copy_from_slice(&[0xff; 6]);
    frame[6..12].copy_from_slice(&mac);
    frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    frame[14..16].copy_from_slice(&1u16.to_be_bytes()); // Ethernet
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&2u16.to_be_bytes()); // reply
    frame[22..28].copy_from_slice(&mac);
    frame[28..32].copy_from_slice(&ip);
    frame[32..38].copy_from_slice(&mac);
    frame[38..42].copy_from_slice(&ip);
    let mut addr = SockaddrLl {
        family: 17,
        protocol: 0x0806u16.to_be(),
        ifindex,
        hatype: 0,
        pkttype: 0,
        halen: 6,
        addr: [0; 8],
    };
    addr.addr[..6].copy_from_slice(&[0xff; 6]);
    for _ in 0..3 {
        unsafe {
            sendto(fd, frame.as_ptr() as *const c_void, frame.len(), 0,
                   &addr as *const SockaddrLl as *const c_void, 20);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    unsafe { close(fd) };
}

/// DNS servers from /etc/resolv.conf (diagnostics display).
pub fn dns_servers() -> Vec<String> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|t| {
            t.lines()
                .filter_map(|l| l.trim().strip_prefix("nameserver"))
                .map(|s| s.trim().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// ICMP echo to `ip` (gateway self-check). Raw socket; PID 1 only.
pub fn ping_once(ip: [u8; 4], timeout: Duration) -> Result<Duration, String> {
    let fd = unsafe { socket(2, 3, 1) }; // AF_INET/SOCK_RAW/IPPROTO_ICMP
    if fd < 0 {
        return Err(format!("ICMPソケット作成失敗: {}", errno()));
    }
    let result = (|| {
        let tv = [timeout.as_secs() as i64, timeout.subsec_micros() as i64];
        unsafe {
            setsockopt(fd, 1, 20, tv.as_ptr() as *const c_void, 16); // SO_RCVTIMEO
        }
        let mut pkt = [0u8; 40];
        pkt[0] = 8; // echo request
        pkt[4..6].copy_from_slice(&0x5944u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&1u16.to_be_bytes());
        for (i, b) in pkt[8..].iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut sum: u32 = 0;
        for pair in pkt.chunks(2) {
            sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        pkt[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        let mut dst = [0u8; 16];
        dst[0] = 2;
        dst[4..8].copy_from_slice(&ip);
        let start = std::time::Instant::now();
        let rc = unsafe {
            sendto(fd, pkt.as_ptr() as *const c_void, pkt.len(), 0,
                   dst.as_ptr() as *const c_void, 16)
        };
        if rc < 0 {
            return Err(format!("送信失敗: {}", errno()));
        }
        let mut buf = [0u8; 128];
        loop {
            let n = unsafe {
                recvfrom(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0,
                         std::ptr::null_mut(), std::ptr::null_mut())
            };
            if n < 0 {
                return Err("応答なし（タイムアウト）".to_string());
            }
            let ihl = ((buf[0] & 0x0f) as usize) * 4;
            if (n as usize) > ihl + 8 && buf[ihl] == 0 && buf[12..16] == ip {
                return Ok(start.elapsed());
            }
        }
    })();
    unsafe { close(fd) };
    result
}

// rtnetlink helpers -----------------------------------------------------

fn nl_attr(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    let len = 4 + data.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// One rtnetlink request with ACK checking. `attrs` are pre-built
/// rtattr bytes appended after the ifinfomsg.
fn nl_link_request(msg_type: u16, flags: u16, ifindex: i32, attrs: &[u8]) -> io::Result<()> {
    let fd = unsafe {
        socket(16 /* AF_NETLINK */, 3 /* SOCK_RAW */, 0)
    };
    if fd < 0 {
        return Err(errno());
    }
    let result = (|| -> io::Result<()> {
        let mut msg = Vec::new();
        let total = 16 + 16 + attrs.len();
        msg.extend_from_slice(&(total as u32).to_ne_bytes());
        msg.extend_from_slice(&msg_type.to_ne_bytes());
        msg.extend_from_slice(&flags.to_ne_bytes());
        msg.extend_from_slice(&1u32.to_ne_bytes()); // seq
        msg.extend_from_slice(&0u32.to_ne_bytes()); // pid
                                                    // ifinfomsg: family, pad, type, index, flags, change
        msg.push(0); // AF_UNSPEC
        msg.push(0);
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&ifindex.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(attrs);
        // sockaddr_nl { family, pad, pid, groups }
        let mut addr = [0u8; 12];
        addr[0..2].copy_from_slice(&16u16.to_ne_bytes());
        let rc = unsafe {
            sendto(
                fd,
                msg.as_ptr() as *const c_void,
                msg.len(),
                0,
                addr.as_ptr() as *const c_void,
                addr.len() as c_uint,
            )
        };
        if rc < 0 {
            return Err(errno());
        }
        // SO_RCVTIMEO 3s so a wedged request cannot hang the GUI.
        let tv = [3i64, 0i64];
        unsafe {
            setsockopt(fd, 1, 20, tv.as_ptr() as *const c_void, 16);
        }
        let mut buf = vec![0u8; 4096];
        let rc = unsafe {
            recvfrom(
                fd,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc < 0 {
            return Err(errno());
        }
        let buf = &buf[..rc as usize];
        if buf.len() >= 20 {
            let nl_type = u16::from_ne_bytes([buf[4], buf[5]]);
            if nl_type == 2 {
                // NLMSG_ERROR: i32 error at offset 16 (0 = ACK)
                let err = i32::from_ne_bytes(buf[16..20].try_into().unwrap());
                if err != 0 {
                    return Err(io::Error::from_raw_os_error(-err));
                }
            }
        }
        Ok(())
    })();
    unsafe { close(fd) };
    result
}

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_EXCL: u16 = 0x200;
const IFLA_IFNAME: u16 = 3;
const IFLA_LINK: u16 = 5;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;

pub fn link_delete(name: &str) -> io::Result<()> {
    let idx = iface_index(name)?;
    nl_link_request(RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, idx, &[])
}

/// Enslave `iface` to `master` (None = detach from any bridge).
pub fn link_set_master(iface: &str, master: Option<&str>) -> io::Result<()> {
    let idx = iface_index(iface)?;
    let master_idx = match master {
        Some(m) => iface_index(m)?,
        None => 0,
    };
    let mut attrs = Vec::new();
    nl_attr(&mut attrs, IFLA_MASTER, &master_idx.to_ne_bytes());
    nl_link_request(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, idx, &attrs)
}

/// Create an 802.1Q VLAN sub-interface `name` on `parent`.
pub fn vlan_create(name: &str, parent: &str, vid: u16) -> io::Result<()> {
    if Path::new(&format!("/sys/class/net/{name}")).exists() {
        return Ok(());
    }
    let parent_idx = iface_index(parent)?;
    let mut info_data = Vec::new();
    nl_attr(
        &mut info_data,
        1, /* IFLA_VLAN_ID */
        &vid.to_ne_bytes(),
    );
    let mut linkinfo = Vec::new();
    nl_attr(&mut linkinfo, 1 /* IFLA_INFO_KIND */, b"vlan\0");
    nl_attr(&mut linkinfo, 2 /* IFLA_INFO_DATA */, &info_data);
    let mut attrs = Vec::new();
    let mut name0 = name.as_bytes().to_vec();
    name0.push(0);
    nl_attr(&mut attrs, IFLA_IFNAME, &name0);
    nl_attr(&mut attrs, IFLA_LINK, &parent_idx.to_ne_bytes());
    nl_attr(&mut attrs, IFLA_LINKINFO, &linkinfo);
    nl_link_request(
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        0,
        &attrs,
    )
}

/// Create a persistent TAP device (survives fd close; QEMU opens it
/// by name). Delete with link_delete().
pub fn tap_create_persist(name: &str) -> io::Result<()> {
    if Path::new(&format!("/sys/class/net/{name}")).exists() {
        return Ok(());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    let fd = file.as_raw_fd();
    let mut req = ifreq(name);
    // IFF_TAP (0x0002) | IFF_NO_PI (0x1000) at flags offset 16.
    req[16..18].copy_from_slice(&0x1002u16.to_ne_bytes());
    let r = ioctl_ifreq(fd, 0x400454ca /* TUNSETIFF */, &mut req);
    if r.is_ok() {
        let rc = unsafe {
            ioctl(fd, 0x400454cb /* TUNSETPERSIST */, 1i32)
        };
        if rc < 0 {
            return Err(errno());
        }
    }
    r
}

#[cfg(test)]
mod route_tests {
    use super::*;
    #[test]
    fn parse_proc_net_route() {
        // eth0 stale /24 + default, eth2 /21: the v0.5.2 photo.
        let text = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
eth0\t0002000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
eth0\t00000000\t0202000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
eth2\t0000000A\t00000000\t0001\t0\t0\t0\t00F8FFFF\t0\t0\t0\n";
        let routes = parse_routes(text);
        assert_eq!(routes.len(), 3);
        assert_eq!(routes[0].iface, "eth0");
        assert_eq!(routes[0].dest, [10, 0, 2, 0]);
        assert_eq!(routes[0].mask, [255, 255, 255, 0]);
        assert_eq!(routes[1].gateway, [10, 0, 2, 2]);
        assert_eq!(routes[2].mask, [255, 255, 248, 0]);
        assert!(parse_routes("header only\n").is_empty());
    }

    #[test]
    fn dhcp_lease_validation() {
        let good = Lease {
            addr: [10, 0, 2, 30],
            mask: [255, 255, 248, 0],
            gateway: Some([10, 0, 0, 1]),
            dns: vec![[10, 0, 0, 1]],
            lease_secs: 3600,
        };
        assert!(validate_lease(&good).is_ok());
        for bad in [
            Lease { addr: [0, 0, 0, 0], ..good.clone() },
            Lease { addr: [10, 0, 7, 255], ..good.clone() }, // broadcast /21
            Lease { addr: [10, 0, 0, 0], ..good.clone() },   // network
            Lease { addr: [127, 0, 0, 5], ..good.clone() },
            Lease { addr: [224, 0, 0, 5], ..good.clone() },
            Lease { mask: [255, 0, 255, 0], ..good.clone() }, // non-contiguous
            Lease { mask: [255, 255, 255, 255], ..good.clone() },
            Lease { gateway: Some([192, 168, 1, 1]), ..good.clone() }, // off-subnet
            Lease { gateway: Some([10, 0, 2, 30]), ..good.clone() },   // == addr
        ] {
            assert!(validate_lease(&bad).is_err(), "{bad:?}");
        }
    }
}
