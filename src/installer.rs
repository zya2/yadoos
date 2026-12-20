//! Real-hardware installer (v0.3.0): install YadoOS onto an
//! internal disk from the GUI wizard.
//!
//! GPT is written by hand (protective MBR + primary/backup GPT,
//! CRC32 from zip.rs); FAT32/ext4 formatting uses the Alpine
//! dosfstools + e2fsprogs bundled by build.py. Layout: ESP
//! 1 GiB (A/B slots; the initramfs carries QEMU) + data (ext4, rest of disk). Kernel,
//! initramfs, bootloader and entries are copied from the boot
//! ESP; /data (config, VM disks, templates, TLS certificate)
//! is copied when the user chooses migration, or seeded fresh.
//! The target is re-mounted read-only and verified before
//! success is reported.
//!
//! Safety: the boot disk is never offered and is re-checked
//! right before the GPT write; disks under 8 GiB or with any
//! mounted partition are refused; the GUI requires selecting
//! the disk, ticking the erase acknowledgement, pressing
//! install, then confirming again in a dialog. Installed loader
//! entries carry yadoos.disk=<gpt-guid> so persistence picks
//! the right YADODATA even while the USB boot disk is attached.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const MIN_DISK_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const ESP_BYTES: u64 = 1024 * 1024 * 1024; // QEMU-carrying initramfs, A/B slots
const ALIGN: u64 = 1024 * 1024;

#[derive(Clone, Debug)]
pub struct DiskInfo {
    pub name: String,
    pub model: String,
    pub serial: String,
    pub size_bytes: u64,
    pub removable: bool,
    pub is_boot: bool,
    pub logical_block_size: u64,
    pub blocked: Option<String>,
}

fn read_sys_trim(path: &Path) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

// ------------------------------------------------------ ISO live media ----
//
// The hybrid ISO boots with yadoos.live=1. The boot medium may
// be a CD-ROM (/dev/sr0, ISO9660), a DD-written USB stick
// (ISO9660 at offset 0 + appended ESP partition), a Rufus
// ISO-mode FAT stick (extracted files), or a Ventoy stick
// (the .iso is a file on an exFAT/NTFS/FAT partition). In all
// cases the medium carries YADOOS-ISO.TXT + the install
// payload (EFI/loader/slots) and must never be an install
// target. Discovery is cached: the boot medium cannot change
// while running, and every disk that carries a verified (or
// even just labelled) YadoOS ISO payload is blocked, while
// other disks — including an already-installed YadoOS disk —
// stay eligible.

#[derive(Clone, Debug)]
enum PayloadSource {
    Device { dev: String, fstype: &'static str },
    IsoFile {
        partition_dev: String,
        partition_fstype: &'static str,
        iso_rel: PathBuf,
    },
}

#[derive(Clone, Default)]
struct BootMedia {
    disks: std::collections::HashSet<String>,
    payload: Option<PayloadSource>,
}

fn marker_version(root: &Path) -> Option<String> {
    let text = std::fs::read_to_string(root.join("YADOOS-ISO.TXT")).ok()?;
    text.lines().find_map(|line| {
        line.trim()
            .strip_prefix("version=")
            .map(|v| v.trim().to_string())
    })
}

fn payload_ok(root: &Path, require_marker: bool) -> bool {
    if require_marker && marker_version(root).as_deref() != Some(crate::state::VERSION) {
        return false;
    }
    let bootloader = root.join("yadoos/BOOTX64.EFI").exists()
        || root.join("EFI/BOOT/BOOTX64.EFI").exists();
    bootloader && esp_has_payload(root)
}

fn whole_disk_of(name: &str) -> String {
    if Path::new("/sys/class/block").join(name).join("partition").exists() {
        crate::sys::parent_disk(name)
    } else {
        name.to_string()
    }
}

fn probe_mount(dev: &str, fstype: &'static str, tag: &str) -> Option<PathBuf> {
    let safe: String = tag
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let mnt = PathBuf::from(format!("/mnt/yadoos-probe-{safe}"));
    let _ = std::fs::create_dir_all(&mnt);
    if mount_ok(dev, &mnt, fstype, true).is_ok() {
        Some(mnt)
    } else {
        None
    }
}

fn find_iso_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in ["", "ISO", "iso", "images", "Images"] {
        let base = if dir.is_empty() {
            root.to_path_buf()
        } else {
            root.join(dir)
        };
        if let Ok(entries) = std::fs::read_dir(&base) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_lowercase();
                if name.contains("yadoos") && name.ends_with(".iso") {
                    let rel = if dir.is_empty() {
                        PathBuf::from(entry.file_name())
                    } else {
                        PathBuf::from(dir).join(entry.file_name())
                    };
                    out.push(rel);
                }
            }
        }
    }
    out.sort();
    out
}

fn discover_boot_media() -> BootMedia {
    let mut media = BootMedia::default();
    if !crate::sys::live_mode_requested() {
        return media;
    }
    for (name, path, label, fstype) in crate::sys::scan_block_labels_pub() {
        let disk = whole_disk_of(&name);
        let label_upper = label.to_uppercase();
        let direct = (fstype == "iso9660" && label_upper.starts_with("YADOOS"))
            || (fstype == "vfat"
                && (label_upper == crate::sys::ESP_LABEL || label_upper.starts_with("YADOOS")));
        if direct {
            // Probe EVERY candidate, not just until a payload is
            // found: a second YadoOS medium must also be blocked
            // as an install target (audit B-H6).
            let mut verified = false;
            if let Some(mnt) = probe_mount(&path, fstype, &name) {
                verified = payload_ok(&mnt, true);
                if verified && media.payload.is_none() {
                    media.payload = Some(PayloadSource::Device {
                        dev: path.clone(),
                        fstype,
                    });
                }
                if crate::sys::umount_fs(&mnt.to_string_lossy()).is_err() {
                    println!("[installer] probe umount failed: {}", mnt.display());
                }
            }
            // iso9660/YADOOS-labelled media are blocked on label
            // alone. A plain YADOESP partition without the ISO
            // marker is an installed disk and stays eligible for
            // reinstall; the DD-written medium is still blocked
            // via its iso9660/YADOOS entry.
            if verified
                || fstype == "iso9660"
                || label_upper.starts_with("YADOOS")
            {
                media.disks.insert(disk.clone());
            }
            continue;
        }
        // Ventoy / ISO-file media: data partition (exFAT/NTFS/FAT)
        // holding yadoos-v*.iso as a file. Every candidate is
        // probed and every verified medium blocked (B-H6).
        let ventoy_candidate = Path::new("/sys/class/block")
            .join(&name)
            .join("partition")
            .exists()
            && (label_upper == "VENTOY"
                || fstype == "exfat"
                || fstype == "ntfs3"
                || fstype == "vfat");
        if ventoy_candidate {
            if let Some(mnt) = probe_mount(&path, fstype, &name) {
                for rel in find_iso_files(&mnt) {
                    let iso_path = mnt.join(&rel);
                    if let Ok(loop_dev) = crate::sys::attach_loop(&iso_path) {
                        let mut verified = false;
                        if let Some(iso_mnt) = probe_mount(&loop_dev, "iso9660", "ventoy-iso") {
                            verified = payload_ok(&iso_mnt, true);
                            let _ = crate::sys::umount_fs(&iso_mnt.to_string_lossy());
                        }
                        let _ = crate::sys::detach_loop(&loop_dev);
                        if verified {
                            media.disks.insert(disk.clone());
                            if media.payload.is_none() {
                                media.payload = Some(PayloadSource::IsoFile {
                                    partition_dev: path.clone(),
                                    partition_fstype: fstype,
                                    iso_rel: rel,
                                });
                            }
                            break;
                        }
                    }
                }
                let _ = crate::sys::umount_fs(&mnt.to_string_lossy());
            }
        }
    }
    if !media.disks.is_empty() {
        println!(
            "[installer] ISO boot media excluded from targets: {}",
            media
                .disks
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    media
}

fn boot_media() -> BootMedia {
    // Cache only a complete discovery (payload found). A failed
    // or partial discovery is retried after 10s instead of
    // being cached forever (audit B-H6): a medium plugged in
    // late, or a transient mount failure, must still be found
    // and blocked before install.
    static CACHE: OnceLock<
        Mutex<Option<(BootMedia, std::time::Instant)>>,
    > = OnceLock::new();
    let cell = CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = cell.lock().unwrap();
    let stale = match &*guard {
        None => true,
        Some((media, at)) => {
            media.payload.is_none()
                && at.elapsed() > std::time::Duration::from_secs(10)
        }
    };
    if stale {
        *guard = Some((discover_boot_media(), std::time::Instant::now()));
    }
    guard
        .as_ref()
        .map(|(m, _)| m.clone())
        .unwrap_or_default()
}

pub fn boot_media_disks() -> std::collections::HashSet<String> {
    boot_media().disks
}

struct PayloadMount {
    path: PathBuf,
    mounts: Vec<PathBuf>,
    loop_dev: Option<String>,
}

impl Drop for PayloadMount {
    fn drop(&mut self) {
        for mnt in self.mounts.iter().rev() {
            let _ = crate::sys::umount_fs(&mnt.to_string_lossy());
        }
        if let Some(dev) = &self.loop_dev {
            let _ = crate::sys::detach_loop(dev);
        }
    }
}

/// Mount the install payload (bootloader + A/B slots + loader
/// entries) read-only: from the ISO boot medium in live mode,
/// otherwise from the boot ESP as before.
fn mount_boot_payload() -> Result<PayloadMount, String> {
    if crate::sys::live_mode_requested() {
        let source = boot_media().payload.ok_or(
            "ISO起動メディアのインストール用ペイロード（YADOOS-ISO.TXT）を特定できません。起動メディアを抜いていないか確認してください",
        )?;
        let mnt = PathBuf::from("/mnt/yadoos-esp-src");
        let _ = std::fs::create_dir_all(&mnt);
        let mut mounts = Vec::new();
        let mut loop_dev = None;
        let result = (|| -> Result<(), String> {
            match &source {
                PayloadSource::Device { dev, fstype } => {
                    mount_ok(dev, &mnt, fstype, true)
                        .map_err(|e| format!("起動メディアをマウントできません: {e}"))?;
                    mounts.push(mnt.clone());
                }
                PayloadSource::IsoFile {
                    partition_dev,
                    partition_fstype,
                    iso_rel,
                } => {
                    let part_mnt = PathBuf::from("/mnt/yadoos-ventoy");
                    let _ = std::fs::create_dir_all(&part_mnt);
                    mount_ok(partition_dev, &part_mnt, partition_fstype, true)
                        .map_err(|e| format!("Ventoyパーティションをマウントできません: {e}"))?;
                    mounts.push(part_mnt.clone());
                    let dev = crate::sys::attach_loop(&part_mnt.join(iso_rel))?;
                    mount_ok(&dev, &mnt, "iso9660", true)
                        .map_err(|e| format!("ISOファイルをマウントできません: {e}"))?;
                    loop_dev = Some(dev);
                    mounts.push(mnt.clone());
                }
            }
            if !payload_ok(&mnt, true) {
                return Err(
                    "起動メディアのペイロードが現在のバージョンと一致しません".into(),
                );
            }
            Ok(())
        })();
        let guard = PayloadMount {
            path: mnt,
            mounts,
            loop_dev,
        };
        result?;
        return Ok(guard);
    }
    let esp_src = find_boot_esp()?;
    let mnt = PathBuf::from("/mnt/yadoos-esp-src");
    let _ = std::fs::create_dir_all(&mnt);
    mount_ok(&esp_src, &mnt, "vfat", true)
        .map_err(|e| format!("起動ESPをマウントできません: {e}"))?;
    Ok(PayloadMount {
        path: mnt.clone(),
        mounts: vec![mnt],
        loop_dev: None,
    })
}

/// True when the boot disk cannot be identified uniquely
/// (multiple YADOESP disks, no /data mount, no GUID match):
/// installation is blocked rather than guessing.
pub fn boot_disk_ambiguous() -> bool {
    // Live mode: every boot-medium disk is blocked individually
    // and the payload source is marker-verified, so multiple
    // YADOESP disks (e.g. ISO USB + installed disk) are fine.
    if crate::sys::live_mode_requested() {
        return false;
    }
    if boot_disk().is_some() {
        return false;
    }
    let mut disks = std::collections::HashSet::new();
    for (name, _path, label) in crate::sys::scan_partitions_pub() {
        if label == crate::sys::ESP_LABEL {
            disks.insert(crate::sys::parent_disk(&name));
        }
    }
    disks.len() > 1
}

fn disk_has_holders(name: &str) -> bool {
    // Device-mapper / RAID / etc. holders on the disk or any
    // partition, and slave relationships, mean something else
    // owns this disk.
    let base = Path::new("/sys/class/block");
    let mut check = vec![base.join(name)];
    if let Ok(entries) = std::fs::read_dir(base) {
        for e in entries.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n != name && crate::sys::parent_disk(&n) == name {
                check.push(e.path());
            }
        }
    }
    check.iter().any(|dir| {
        for sub in ["holders", "slaves"] {
            if let Ok(mut it) = std::fs::read_dir(dir.join(sub)) {
                if it.next().is_some() {
                    return true;
                }
            }
        }
        false
    })
}

fn disk_has_swap(name: &str) -> bool {
    if let Ok(text) = std::fs::read_to_string("/proc/swaps") {
        for line in text.lines().skip(1) {
            if let Some(src) = line.split_whitespace().next() {
                if let Some(part) = src.strip_prefix("/dev/") {
                    if crate::sys::parent_disk(part) == name {
                        return true;
                    }
                }
            }
        }
    }
    false
}

impl DiskInfo {
    pub fn eligible(&self) -> bool {
        self.blocked.is_none()
    }
    pub fn size_label(&self) -> String {
        fmt_size(self.size_bytes)
    }
}

pub fn fmt_size(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes as f64 >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB)
    } else {
        format!("{:.0} MiB", bytes as f64 / MIB)
    }
}

fn mounted_sources() -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/proc/mounts") {
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            if let (Some(src), Some(mnt)) = (fields.next(), fields.next()) {
                if let Some(name) = src.strip_prefix("/dev/") {
                    out.push((name.to_string(), mnt.to_string()));
                }
            }
        }
    }
    out
}

/// The disk YadoOS booted from (holds /data), if persistence is
/// active; falls back to the ESP label.
pub fn boot_disk() -> Option<String> {
    if crate::sys::live_mode_requested() {
        let disks = boot_media_disks();
        return if disks.len() == 1 {
            disks.into_iter().next()
        } else {
            None
        };
    }
    for (src, mnt) in mounted_sources() {
        if mnt == "/data" {
            return Some(crate::sys::parent_disk(&src));
        }
    }
    if let Some(guid) = crate::sys::cmdline_token("yadoos.disk") {
        for (name, _path, label) in crate::sys::scan_partitions_pub() {
            if label == crate::sys::ESP_LABEL {
                let disk = crate::sys::parent_disk(&name);
                if crate::sys::disk_guid(&disk).as_deref() == Some(guid.as_str()) {
                    return Some(disk);
                }
            }
        }
    }
    // Sole ESP disk only; multiple ESPs with no stronger
    // evidence is ambiguous (boot_disk_ambiguous) and blocks
    // installation instead of picking the first.
    let mut disks = std::collections::HashSet::new();
    for (name, _path, label) in crate::sys::scan_partitions_pub() {
        if label == crate::sys::ESP_LABEL {
            disks.insert(crate::sys::parent_disk(&name));
        }
    }
    if disks.len() == 1 {
        disks.into_iter().next()
    } else {
        None
    }
}

pub fn list_disks() -> Vec<DiskInfo> {
    let boot = boot_disk();
    let boot_media = boot_media_disks();
    let mounts = mounted_sources();
    let mut disks = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/block") else {
        return disks;
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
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
        let sys = Path::new("/sys/class/block").join(&name);
        if sys.join("partition").exists() {
            continue;
        }
        let sectors: u64 = std::fs::read_to_string(sys.join("size"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let size_bytes = sectors * 512;
        if size_bytes == 0 {
            continue;
        }
        let model = std::fs::read_to_string(sys.join("device/model"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "(不明)".to_string());
        let removable = std::fs::read_to_string(sys.join("removable"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let serial = {
            let mut v = read_sys_trim(&sys.join("device/serial"));
            if v.is_empty() {
                v = read_sys_trim(&sys.join("serial"));
            }
            if v.is_empty() {
                v = read_sys_trim(&sys.join("device/wwid"));
            }
            v
        };
        let logical_block_size: u64 = read_sys_trim(&sys.join("queue/logical_block_size"))
            .parse()
            .unwrap_or(512);
        let is_boot = boot.as_deref() == Some(name.as_str()) || boot_media.contains(&name);
        let mounted_here = mounts
            .iter()
            .any(|(src, _)| crate::sys::parent_disk(src) == name);
        let blocked = if boot.is_none() && boot_disk_ambiguous() {
            Some(
                "起動ディスクを特定できません（YADOESPが複数）。他のYadoOSディスクを外してください"
                    .to_string(),
            )
        } else if is_boot {
            Some(
                if crate::sys::live_mode_requested() {
                    "起動メディアのため選択できません"
                } else {
                    "起動ディスクのため選択できません"
                }
                .to_string(),
            )
        } else if size_bytes < MIN_DISK_BYTES {
            Some(format!(
                "容量不足（最低 {} 必要）",
                fmt_size(MIN_DISK_BYTES)
            ))
        } else if logical_block_size != 512 {
            Some(format!(
                "論理セクタサイズ{}バイト（4Kn等）は未対応です",
                logical_block_size
            ))
        } else if mounted_here {
            Some("マウント中のパーティションがあります".to_string())
        } else if disk_has_swap(&name) {
            Some("スワップとして使用中です".to_string())
        } else if disk_has_holders(&name) {
            Some("RAID/device-mapper等が使用中です（holders/slaves）".to_string())
        } else if !Path::new("/dev").join(&name).exists() {
            Some("デバイスが見つかりません".to_string())
        } else {
            None
        };
        disks.push(DiskInfo {
            name,
            model: if model.is_empty() {
                "(不明)".into()
            } else {
                model
            },
            serial,
            size_bytes,
            removable,
            is_boot,
            logical_block_size,
            blocked,
        });
    }
    disks
}

// ------------------------------------------------------------ status -------

#[derive(Clone, Debug)]
pub struct InstallStatus {
    pub phase: String, // idle | running | done | failed
    pub stage: String,
    pub percent: u32,
    pub message: String,
    pub log: Vec<String>,
    pub target: String,
}

impl Default for InstallStatus {
    fn default() -> Self {
        InstallStatus {
            phase: "idle".into(),
            stage: String::new(),
            percent: 0,
            message: String::new(),
            log: Vec::new(),
            target: String::new(),
        }
    }
}

static STATUS: OnceLock<Mutex<InstallStatus>> = OnceLock::new();

fn status_cell() -> &'static Mutex<InstallStatus> {
    STATUS.get_or_init(|| Mutex::new(InstallStatus::default()))
}

pub fn status() -> InstallStatus {
    status_cell().lock().unwrap().clone()
}

fn set_stage(stage: &str, percent: u32) {
    println!("[installer] {percent}% {stage}");
    let mut st = status_cell().lock().unwrap();
    st.stage = stage.to_string();
    st.percent = percent;
    st.log.push(stage.to_string());
    if st.log.len() > 40 {
        st.log.remove(0);
    }
}

fn log_line(line: String) {
    println!("[installer] {line}");
    let mut st = status_cell().lock().unwrap();
    st.log.push(line);
    if st.log.len() > 40 {
        st.log.remove(0);
    }
}

/// Start installing onto `disk_name` in a background thread.
/// Refuses boot disks, small disks and mounted targets.
pub fn start(disk_name: &str, migrate: bool) -> Result<(), String> {
    {
        let st = status_cell().lock().unwrap();
        if st.phase == "running" {
            return Err("インストールが既に実行中です".into());
        }
    }
    // All guards live here, not only in the UI: maintenance
    // single-flight, no running/transitional VMs, unambiguous
    // boot disk, serial pinned for recheck before the write.
    let maintenance = crate::vm::claim_maintenance("installer")?;
    if crate::vm::statuses()
        .iter()
        .any(|s| s.running || crate::vm::transitional_op(s.def.id).is_some())
    {
        return Err("稼働中または処理中のVMがあるためインストールできません".into());
    }
    if boot_disk_ambiguous() {
        return Err(
            "起動ディスクを特定できません（YADOESPが複数）。他のYadoOSディスクを外してください"
                .into(),
        );
    }
    let disk = list_disks()
        .into_iter()
        .find(|d| d.name == disk_name)
        .ok_or_else(|| format!("ディスク {disk_name} が見つかりません"))?;
    if let Some(reason) = &disk.blocked {
        return Err(format!(
            "/dev/{} にはインストールできません: {reason}",
            disk.name
        ));
    }
    let pinned_serial = disk.serial.clone();
    let pinned_model = disk.model.clone();
    let pinned_size = disk.size_bytes;
    {
        let mut st = status_cell().lock().unwrap();
        *st = InstallStatus {
            phase: "running".into(),
            stage: "開始しています...".into(),
            percent: 0,
            message: String::new(),
            log: Vec::new(),
            target: disk.name.clone(),
        };
    }
    let target = disk.name.clone();
    std::thread::spawn(move || {
        let _maintenance = maintenance;
        match install(&target, migrate, &pinned_serial, &pinned_model, pinned_size) {
            Ok(()) => {
                let mut st = status_cell().lock().unwrap();
                st.phase = "done".into();
                st.percent = 100;
                st.stage = "インストール完了".into();
                st.message = "インストールが完了しました。再起動して、ブートメニューで内蔵ディスクを選んでください（USBは抜いても構いません）。Secure Bootはオフのままにしてください。".into();
                println!("[installer] done: /dev/{target}");
            }
            Err(e) => {
                let mut st = status_cell().lock().unwrap();
                st.phase = "failed".into();
                st.stage = "インストール失敗".into();
                st.message = format!(
                "{e}\n起動ディスクには何も書き込んでいません。YadoOSはこのまま使い続けられます。"
            );
                eprintln!("[installer] failed: {e}");
            }
        }
    });
    Ok(())
}

// ------------------------------------------------------------ install ------

struct Layout {
    esp: (u64, u64),
    data: (u64, u64),
}

fn plan_layout(disk_bytes: u64) -> Layout {
    let usable_end = disk_bytes - ALIGN;
    let esp_start = ALIGN;
    let esp_end = esp_start + ESP_BYTES;
    Layout {
        esp: (esp_start, ESP_BYTES),
        data: (esp_end, usable_end - esp_end),
    }
}

pub fn layout_summary(disk_bytes: u64) -> String {
    let l = plan_layout(disk_bytes);
    format!(
        "ESP {} (A/Bスロット) / data {} (ext4)",
        fmt_size(l.esp.1),
        fmt_size(l.data.1)
    )
}

fn part_dev(disk: &str, index: u32) -> String {
    if disk
        .chars()
        .last()
        .map(|c| c.is_ascii_digit())
        .unwrap_or(false)
    {
        format!("/dev/{disk}p{index}")
    } else {
        format!("/dev/{disk}{index}")
    }
}

fn install(
    target: &str,
    migrate: bool,
    pinned_serial: &str,
    pinned_model: &str,
    pinned_size: u64,
) -> Result<(), String> {
    let disk = list_disks()
        .into_iter()
        .find(|d| d.name == target)
        .ok_or_else(|| format!("ディスク {target} が見つかりません"))?;
    if let Some(reason) = &disk.blocked {
        return Err(format!(
            "/dev/{target} にはインストールできません: {reason}"
        ));
    }
    if boot_disk().as_deref() == Some(target)
        || boot_media_disks().contains(target)
        || boot_disk_ambiguous()
    {
        return Err("起動ディスク/起動メディアにはインストールできません".into());
    }
    // Serial recheck: the device behind the name must still be
    // the disk the operator selected.
    if !pinned_serial.is_empty() && disk.serial != pinned_serial {
        return Err(format!(
            "対象ディスクのシリアルが変わりました（選択時 {pinned_serial} / 現在 {}）。中止します",
            disk.serial
        ));
    }
    let dev_path = format!("/dev/{target}");
    let layout = plan_layout(disk.size_bytes);
    log_line(format!(
        "target {dev_path} ({}, {}) layout: {}",
        disk.model,
        disk.size_label(),
        layout_summary(disk.size_bytes)
    ));

    set_stage("起動メディア/ESPを確認しています", 3);
    let payload = mount_boot_payload()?;
    install_inner(
        target,
        &dev_path,
        &layout,
        migrate,
        &payload.path,
        pinned_serial,
        pinned_model,
        pinned_size,
    )
}

/// Re-verify target identity immediately before destructive
/// writes (audit B-M5): same serial/model/size as selected, not
/// boot media, not blocked, layout fits the actual disk.
fn recheck_target(
    target: &str,
    pinned_serial: &str,
    pinned_model: &str,
    pinned_size: u64,
    layout: &Layout,
) -> Result<(), String> {
    let disk = list_disks()
        .into_iter()
        .find(|d| d.name == target)
        .ok_or_else(|| format!("対象ディスク {target} が消えました。中止します"))?;
    if let Some(reason) = &disk.blocked {
        return Err(format!(
            "/dev/{target} にはインストールできません: {reason}"
        ));
    }
    if boot_disk().as_deref() == Some(target)
        || boot_media_disks().contains(target)
        || boot_disk_ambiguous()
    {
        return Err("起動ディスク/起動メディアにはインストールできません".into());
    }
    if !pinned_serial.is_empty() && disk.serial != pinned_serial {
        return Err(format!(
            "対象ディスクのシリアルが変わりました（選択時 {pinned_serial} / 現在 {}）。中止します",
            disk.serial
        ));
    }
    if disk.model != pinned_model || disk.size_bytes != pinned_size {
        return Err(format!(
            "対象ディスクが変わりました（選択時 {} {} / 現在 {} {}）。中止します",
            pinned_model,
            fmt_size(pinned_size),
            disk.model,
            fmt_size(disk.size_bytes)
        ));
    }
    if layout.data.0 + layout.data.1 > disk.size_bytes
        || layout.esp.0 + layout.esp.1 > disk.size_bytes
    {
        return Err("レイアウトが対象ディスクに収まりません".into());
    }
    Ok(())
}

fn find_boot_esp() -> Result<String, String> {
    let boot = boot_disk();
    let mut candidates = Vec::new();
    for (name, path, label) in crate::sys::scan_partitions_pub() {
        if label == crate::sys::ESP_LABEL {
            if let Some(b) = &boot {
                if crate::sys::parent_disk(&name) == *b {
                    return Ok(path);
                }
            } else {
                candidates.push(path);
            }
        }
    }
    if candidates.len() == 1 {
        return Ok(candidates.into_iter().next().unwrap());
    }
    Err(
        "起動ESP（YADOESP）を特定できません。USB/イメージから起動し、他のYadoOSディスクを外してください"
            .into(),
    )
}

fn tree_size(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.is_file() {
            return meta.len();
        }
    }
    if let Ok(entries) = std::fs::read_dir(path) {
        for e in entries.flatten() {
            total += tree_size(&e.path());
        }
    }
    total
}

fn esp_has_payload(esp: &Path) -> bool {
    let pair = |dir: &Path| dir.join("vmlinuz").exists() && dir.join("initramfs.cpio.gz").exists();
    pair(&esp.join("slots/a")) || pair(&esp.join("slots/b"))
}

fn install_inner(
    target: &str,
    dev_path: &str,
    layout: &Layout,
    migrate: bool,
    esp_mnt: &Path,
    pinned_serial: &str,
    pinned_model: &str,
    pinned_size: u64,
) -> Result<(), String> {
    if !esp_mnt.join("yadoos/BOOTX64.EFI").exists()
        && !esp_mnt.join("EFI/BOOT/BOOTX64.EFI").exists()
    {
        return Err("起動メディア/ESPにブートローダーがありません".into());
    }
    if !esp_has_payload(esp_mnt) {
        return Err("起動ESPにカーネル/initramfs（slots/a・slots/b）がありません".into());
    }
    // Size precheck before anything destructive.
    let esp_payload = tree_size(&esp_mnt.join("EFI"))
        + tree_size(&esp_mnt.join("slots"))
        + tree_size(&esp_mnt.join("loader"));
    if esp_payload > layout.esp.1.saturating_sub(16 * 1024 * 1024) {
        return Err(format!(
            "起動ESPの内容（{}）が対象ESP（{}）に収まりません",
            fmt_size(esp_payload),
            fmt_size(layout.esp.1)
        ));
    }
    if migrate {
        let data_size = tree_size(Path::new("/data"));
        if data_size > layout.data.1.saturating_sub(64 * 1024 * 1024) {
            return Err(format!(
                "移行データ（{}）が対象data領域（{}）に収まりません。大きいVMディスクを整理するか、移行なしでインストールしてください",
                fmt_size(data_size),
                fmt_size(layout.data.1)
            ));
        }
    }

    // Identity re-check immediately before the destructive GPT
    // write (audit B-M5).
    recheck_target(target, pinned_serial, pinned_model, pinned_size, layout)?;
    set_stage("パーティションテーブル (GPT) を書き込んでいます", 8);
    let disk_guid = write_gpt(dev_path, layout)?;
    crate::sys::reread_partition_table(dev_path);
    let esp_dev = part_dev(target, 1);
    let data_dev = part_dev(target, 2);
    for dev in [&esp_dev, &data_dev] {
        wait_for_device(dev)?;
        let part_name = dev.trim_start_matches("/dev/");
        if crate::sys::parent_disk(part_name) != target {
            return Err(format!(
                "パーティション {dev} が対象ディスク {target} のものではありません。中止します"
            ));
        }
    }
    // Re-check identity again before mkfs.
    recheck_target(target, pinned_serial, pinned_model, pinned_size, layout)
        .map_err(|e| format!("フォーマット直前の確認で中止しました: {e}"))?;

    set_stage("ESPをフォーマットしています (FAT32)", 18);
    run_tool(
        &["/sbin/mkfs.fat", "/usr/sbin/mkfs.fat", "/sbin/mkfs.vfat"],
        &["-F", "32", "-n", crate::sys::ESP_LABEL, &esp_dev],
    )?;
    set_stage("dataパーティションをフォーマットしています (ext4)", 35);
    run_tool(
        &["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4"],
        &["-q", "-F", "-L", crate::sys::DATA_LABEL, &data_dev],
    )?;

    let esp_dst = PathBuf::from("/mnt/yadoos-install-esp");
    let data_dst = PathBuf::from("/mnt/yadoos-install-data");
    for d in [&esp_dst, &data_dst] {
        let _ = std::fs::create_dir_all(d);
    }
    let mount_all = (|| -> Result<(), String> {
        mount_ok(&esp_dev, &esp_dst, "vfat", false)
            .map_err(|e| format!("ESPをマウントできません: {e}"))?;
        mount_ok(&data_dev, &data_dst, "ext4", false)
            .map_err(|e| format!("dataをマウントできません: {e}"))?;
        Ok(())
    })();
    if let Err(e) = mount_all {
        let _ = crate::sys::umount_fs(&esp_dst.to_string_lossy());
        let _ = crate::sys::umount_fs(&data_dst.to_string_lossy());
        return Err(e);
    }

    let copy_result = (|| -> Result<(), String> {
        set_stage("ブートローダーとA/Bスロットをコピーしています", 55);
        copy_esp(esp_mnt, &esp_dst, &disk_guid)?;
        if migrate {
            set_stage("設定・VM・証明書 (data) をコピーしています", 80);
            // Flush config + VM data before copying /data.
            crate::sys::sync_disks();
            copy_tree(Path::new("/data"), &data_dst)?;
        } else {
            set_stage("初期データを配置しています", 80);
            let _ = std::fs::write(
                data_dst.join("README-data.txt"),
                "YadoOS data partition (yadoos.conf, vms/, templates/, iso/, tls certificate).\n",
            );
        }
        set_stage("書き込みを確定しています (sync)", 92);
        crate::sys::sync_disks();
        Ok(())
    })();
    let umount_data = crate::sys::umount_fs(&data_dst.to_string_lossy());
    let umount_esp = crate::sys::umount_fs(&esp_dst.to_string_lossy());
    copy_result?;
    if umount_data.is_err() || umount_esp.is_err() {
        return Err(
            "インストール先のアンマウントに失敗しました（書き込みが確定していない可能性があります）"
                .into(),
        );
    }

    set_stage("インストール結果を検証しています", 97);
    verify_install(&esp_dev, &data_dev, migrate)?;
    crate::sys::sync_disks();
    set_stage("完了", 100);
    Ok(())
}

fn mount_ok(dev: &str, mnt: &Path, fstype: &str, readonly: bool) -> Result<(), String> {
    let flags = crate::sys::MS_NOSUID
        | crate::sys::MS_NODEV
        | crate::sys::MS_NOEXEC
        | if readonly {
            crate::sys::MS_RDONLY
        } else {
            crate::sys::MS_SYNCHRONOUS
        };
    let data = if fstype == "vfat" {
        Some("iocharset=utf8,umask=022")
    } else {
        None
    };
    if crate::sys::mount_fs(dev, &mnt.to_string_lossy(), fstype, flags, data) {
        Ok(())
    } else {
        Err(format!("mount {dev} ({fstype}) に失敗しました"))
    }
}

fn wait_for_device(dev: &str) -> Result<(), String> {
    for _ in 0..50 {
        if Path::new(dev).exists() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    Err(format!("パーティション {dev} が現れませんでした"))
}

fn run_tool(candidates: &[&str], args: &[&str]) -> Result<(), String> {
    let program = candidates
        .iter()
        .find(|p| Path::new(p).exists())
        .ok_or_else(|| {
            format!(
                "フォーマットツールが見つかりません: {}",
                candidates.join(", ")
            )
        })?;
    log_line(format!("run {program} {}", args.join(" ")));
    // PID 1 reaper may collect this child before wait() sees it;
    // recover the exit code from the reaper's record.
    static TOOL_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = TOOL_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let log_path = format!("/tmp/yadoos-mkfs-{}-{n}.log", std::process::id());
    let log_file = std::fs::File::create(&log_path)
        .map_err(|e| format!("{program} のログを作れません: {e}"))?;
    let log_file2 = log_file
        .try_clone()
        .map_err(|e| format!("{program} のログを作れません: {e}"))?;
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdout(log_file)
        .stderr(log_file2)
        .spawn()
        .map_err(|e| format!("{program} を実行できません: {e}"))?;
    let pid = child.id() as i32;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
    let exit_code: i32 = loop {
        if std::time::Instant::now() > deadline {
            crate::sys::kill_pid(pid as u32, 9);
            let _ = std::fs::remove_file(&log_path);
            return Err(format!("{program} がタイムアウトしました（600秒）"));
        }
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(_) => {
                let mut found = None;
                for _ in 0..50 {
                    if let Some(raw) = crate::sys::reaped_status(pid) {
                        found = Some(raw);
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                match found {
                    Some(raw) if raw & 0x7f == 0 => break (raw >> 8) & 0xff,
                    Some(raw) => break -(raw & 0x7f),
                    None => return Err(format!("{program} の終了状態を確認できませんでした")),
                }
            }
        }
    };
    let output = std::fs::read_to_string(&log_path).unwrap_or_default();
    let _ = std::fs::remove_file(&log_path);
    for line in output.lines() {
        if !line.trim().is_empty() {
            log_line(line.trim().to_string());
        }
    }
    if exit_code != 0 {
        return Err(format!(
            "{} が失敗しました (exit {}): {}",
            program,
            exit_code,
            output.trim().chars().take(300).collect::<String>()
        ));
    }
    Ok(())
}

fn copy_esp(src: &Path, dst: &Path, disk_guid: &str) -> Result<(), String> {
    // The ISO's EFI/BOOT/BOOTX64.EFI is GRUB (live boot only);
    // the installed disk boots systemd-boot, carried on the ISO
    // as yadoos/BOOTX64.EFI. A plain boot ESP has no such file
    // and its EFI/BOOT/BOOTX64.EFI already is systemd-boot.
    let payload_boot = src.join("yadoos/BOOTX64.EFI");
    if payload_boot.exists() {
        copy_file(&payload_boot, &dst.join("EFI/BOOT/BOOTX64.EFI"))?;
    } else {
        copy_tree(&src.join("EFI"), &dst.join("EFI"))?;
    }
    for dir in ["slots", "yadoos"] {
        if src.join(dir).is_dir() {
            copy_tree(&src.join(dir), &dst.join(dir))?;
        }
    }
    for file in ["README.txt"] {
        let from = src.join(file);
        if from.exists() {
            copy_file(&from, &dst.join(file))?;
        }
    }
    // Loader entries: same as boot image, yadoos.disk= rewritten
    // to the target disk GUID.
    let entries_dst = dst.join("loader/entries");
    std::fs::create_dir_all(&entries_dst).map_err(|e| format!("loaderフォルダ作成失敗: {e}"))?;
    let entries_src = src.join("loader/entries");
    let mut wrote = 0;
    if let Ok(read) = std::fs::read_dir(&entries_src) {
        for entry in read.filter_map(|e| e.ok()) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".conf") {
                continue;
            }
            let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
            let mut out = String::new();
            for line in text.lines() {
                if line.starts_with("options") {
                    let mut tokens: Vec<String> = line
                        .split_whitespace()
                        .filter(|tok| {
                            !tok.starts_with("yadoos.disk=")
                                && !tok.starts_with("yadoos.live=")
                                && !tok.starts_with("yadoos.testpin=")
                        })
                        .map(|tok| tok.to_string())
                        .collect();
                    tokens.push(format!("yadoos.disk={disk_guid}"));
                    out.push_str(&tokens.join(" "));
                    out.push('\n');
                } else {
                    out.push_str(line);
                    out.push('\n');
                }
            }
            std::fs::write(entries_dst.join(&name), out)
                .map_err(|e| format!("ブートエントリ書き込み失敗: {e}"))?;
            wrote += 1;
        }
    }
    if wrote == 0 {
        return Err("起動ESPにブートエントリがありません".into());
    }
    // Choose a PROVEN slot for the fresh install (audit B-M6):
    // never promote a pending (unproven) slot from the source.
    // Source state current/previous are proven; pending is not.
    let (src_current, src_previous, src_pending) = {
        let mut cur = String::new();
        let mut prev = String::new();
        let mut pend = String::new();
        if let Ok(text) = std::fs::read_to_string(src.join("yadoos/update-state.conf")) {
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    match k.trim() {
                        "current" => cur = v.trim().into(),
                        "previous" => prev = v.trim().into(),
                        "pending" => pend = v.trim().into(),
                        _ => {}
                    }
                }
            }
        }
        (cur, prev, pend)
    };
    let complete = |slot: &str, proven: bool| {
        crate::update::slot_complete(dst, slot, proven)
    };
    let default_slot = [src_current.as_str(), src_previous.as_str(), "a", "b"]
        .into_iter()
        .find(|slot| {
            (*slot == "a" || *slot == "b")
                && *slot != src_pending
                && complete(slot, true)
        })
        .map(|s| s.to_string())
        .ok_or(
            "起動メディアに確定済み（pendingでない）完全なスロットがありません。先に更新を確定してからインストールしてください",
        )?;
    // Loader default rewritten to the proven slot (not copied).
    {
        use std::io::Write;
        let loader_dst = dst.join("loader/loader.conf");
        if let Some(parent) = loader_dst.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("loaderフォルダ作成失敗: {e}"))?;
        }
        let mut f = std::fs::File::create(&loader_dst)
            .map_err(|e| format!("loader.conf書き込み失敗: {e}"))?;
        f.write_all(
            format!("timeout 0\ndefault yadoos-{default_slot}.conf\nconsole-mode max\n")
                .as_bytes(),
        )
        .map_err(|e| format!("loader.conf書き込み失敗: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("loader.conf同期失敗: {e}"))?;
    }
    // Reset A/B update state: current=proven, previous=other
    // only if complete, pending cleared.
    let other = if default_slot == "a" { "b" } else { "a" };
    let other = if complete(other, true) { other } else { "" };
    let version_of = |slot: &str| {
        std::fs::read_to_string(dst.join(format!("slots/{slot}/version.txt")))
            .map(|v| v.trim().to_string())
            .unwrap_or_default()
    };
    let state_dir = dst.join("yadoos");
    std::fs::create_dir_all(&state_dir)
        .map_err(|e| format!("yadoosフォルダ作成失敗: {e}"))?;
    {
        use std::io::Write;
        let mut f = std::fs::File::create(state_dir.join("update-state.conf"))
            .map_err(|e| format!("更新状態のリセット失敗: {e}"))?;
        f.write_all(
            format!(
                "# YadoOS A/B update state (reset by installer)\ncurrent={default_slot}\nprevious={other}\npending=\ntries=0\nversion_a={}\nversion_b={}\nlast_result=installed\n",
                version_of("a"),
                version_of("b")
            )
            .as_bytes(),
        )
        .map_err(|e| format!("更新状態のリセット失敗: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("更新状態の同期失敗: {e}"))?;
    }
    // Verify copied payload hashes source vs dest (audit B-M6),
    // not just existence.
    let boot_src = if payload_boot.exists() {
        payload_boot.clone()
    } else {
        src.join("EFI/BOOT/BOOTX64.EFI")
    };
    verify_same_hash(&boot_src, &dst.join("EFI/BOOT/BOOTX64.EFI"))?;
    for slot in ["a", "b"] {
        for file in ["vmlinuz", "initramfs.cpio.gz", "version.txt"] {
            let from = src.join(format!("slots/{slot}/{file}"));
            if from.exists() {
                verify_same_hash(&from, &dst.join(format!("slots/{slot}/{file}")))?;
            }
        }
    }
    Ok(())
}

fn file_sha256(path: &Path) -> Result<String, String> {
    let data = std::fs::read(path)
        .map_err(|e| format!("{} を読めません: {e}", path.display()))?;
    Ok(crate::update::sha256_hex(&data))
}

fn verify_same_hash(src: &Path, dst: &Path) -> Result<(), String> {
    let a = file_sha256(src)?;
    let b = file_sha256(dst)?;
    if a != b {
        return Err(format!(
            "コピー検証失敗: {} のSHA-256が一致しません",
            dst.display()
        ));
    }
    Ok(())
}

fn copy_file(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("フォルダ作成失敗: {e}"))?;
    }
    let mut from =
        std::fs::File::open(src).map_err(|e| format!("{} を開けません: {e}", src.display()))?;
    let mut to = std::fs::File::create(dst)
        .map_err(|e| format!("{} を作成できません: {e}", dst.display()))?;
    // Sparse-aware copy: all-zero chunks become holes, so VM
    // disks do not balloon during migration.
    let mut buf = vec![0u8; 1024 * 1024];
    let mut written: u64 = 0;
    loop {
        let n = from
            .read(&mut buf)
            .map_err(|e| format!("{} のコピー失敗: {e}", src.display()))?;
        if n == 0 {
            break;
        }
        if buf[..n].iter().all(|b| *b == 0) {
            to.seek(SeekFrom::Current(n as i64))
                .map_err(|e| format!("{} のコピー失敗: {e}", src.display()))?;
        } else {
            to.write_all(&buf[..n])
                .map_err(|e| format!("{} のコピー失敗: {e}", src.display()))?;
        }
        written += n as u64;
    }
    to.set_len(written)
        .map_err(|e| format!("{} のコピー失敗: {e}", src.display()))?;
    to.sync_all()
        .map_err(|e| format!("{} の同期失敗: {e}", dst.display()))?;
    Ok(())
}

fn copy_tree(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| format!("フォルダ作成失敗: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata(src) {
            crate::sys::chown_path(&dst.to_string_lossy(), meta.uid(), meta.gid());
        }
    }
    let entries =
        std::fs::read_dir(src).map_err(|e| format!("{} を読めません: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("コピー失敗: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(".tmp-") || name == "lost+found" {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        let meta = std::fs::symlink_metadata(&from)
            .map_err(|e| format!("{} の情報取得失敗: {e}", from.display()))?;
        if meta.file_type().is_symlink() {
            // Never follow symlinks out of the source tree.
            log_line(format!(
                "シンボリックリンクをスキップしました: {}",
                from.display()
            ));
            continue;
        }
        if meta.is_dir() {
            copy_tree(&from, &to)?;
        } else if meta.is_file() {
            copy_file(&from, &to)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let mode = meta.permissions().mode() & 0o777;
                let _ = std::fs::set_permissions(&to, std::fs::Permissions::from_mode(mode));
                crate::sys::chown_path(&to.to_string_lossy(), meta.uid(), meta.gid());
            }
        }
    }
    Ok(())
}

fn verify_install(esp_dev: &str, data_dev: &str, migrate: bool) -> Result<(), String> {
    for (dev, want) in [
        (esp_dev, crate::sys::ESP_LABEL),
        (data_dev, crate::sys::DATA_LABEL),
    ] {
        let name = dev.trim_start_matches("/dev/");
        let label = crate::sys::partition_label_of(name);
        if label != want {
            return Err(format!(
                "検証失敗: {dev} のラベルが {label:?}（期待 {want}）"
            ));
        }
    }
    let mnt = PathBuf::from("/mnt/yadoos-verify");
    let _ = std::fs::create_dir_all(&mnt);
    mount_ok(esp_dev, &mnt, "vfat", true)
        .map_err(|e| format!("検証用マウント失敗 ({esp_dev}): {e}"))?;
    let ok = mnt.join("EFI/BOOT/BOOTX64.EFI").exists() && esp_has_payload(&mnt);
    let _ = crate::sys::umount_fs(&mnt.to_string_lossy());
    if !ok {
        return Err(format!("検証失敗: {esp_dev} にブートファイルがありません"));
    }
    if migrate && Path::new("/data/yadoos.conf").exists() {
        mount_ok(data_dev, &mnt, "ext4", true)
            .map_err(|e| format!("検証用マウント失敗 ({data_dev}): {e}"))?;
        let ok = mnt.join("yadoos.conf").exists();
        let _ = crate::sys::umount_fs(&mnt.to_string_lossy());
        if !ok {
            return Err("検証失敗: 移行したyadoos.confがありません".into());
        }
    }
    log_line("verify ok: labels + boot files".into());
    Ok(())
}

// ---------------------------------------------------------------- GPT ------

const GUID_ESP: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
const GUID_LINUX_FS: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";

fn guid_bytes(text: &str) -> [u8; 16] {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    let raw: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect();
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&[raw[3], raw[2], raw[1], raw[0]]);
    out[4..6].copy_from_slice(&[raw[5], raw[4]]);
    out[6..8].copy_from_slice(&[raw[7], raw[6]]);
    out[8..16].copy_from_slice(&raw[8..16]);
    out
}

fn random_guid() -> Result<([u8; 16], String), String> {
    let mut bytes = [0u8; 16];
    // Fail closed: a predictable disk GUID defeats the
    // yadoos.disk= persistence selection.
    let mut ok = false;
    for _ in 0..5 {
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut bytes).is_ok() {
                ok = true;
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if !ok {
        return Err("/dev/urandom を読めないためGUIDを生成できません".into());
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let text = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[3], bytes[2], bytes[1], bytes[0],
        bytes[5], bytes[4],
        bytes[7], bytes[6],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    );
    Ok((bytes, text))
}

fn write_gpt(dev_path: &str, layout: &Layout) -> Result<String, String> {
    const SECTOR: u64 = 512;
    let mut dev = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dev_path)
        .map_err(|e| format!("{dev_path} を開けません: {e}"))?;
    let disk_bytes = dev
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("ディスクサイズ取得失敗: {e}"))?;
    if disk_bytes < MIN_DISK_BYTES {
        return Err(format!(
            "ディスクが小さすぎます（{}、最低 {}）",
            fmt_size(disk_bytes),
            fmt_size(MIN_DISK_BYTES)
        ));
    }
    if layout.data.0 + layout.data.1 > disk_bytes
        || layout.esp.0 + layout.esp.1 > disk_bytes
    {
        return Err("レイアウトが実際のディスクサイズに収まりません".into());
    }
    let total_sectors = disk_bytes / SECTOR;
    let (disk_guid_bytes, disk_guid_text) = random_guid()?;

    let parts: [(&str, (u64, u64), &str); 2] = [
        (GUID_ESP, layout.esp, "ESP"),
        (GUID_LINUX_FS, layout.data, "data"),
    ];
    let mut entries = vec![0u8; 128 * 128];
    for (i, (type_guid, (start, size), name)) in parts.iter().enumerate() {
        let off = i * 128;
        entries[off..off + 16].copy_from_slice(&guid_bytes(type_guid));
        let (unique, _) = random_guid()?;
        entries[off + 16..off + 32].copy_from_slice(&unique);
        entries[off + 32..off + 40].copy_from_slice(&(start / SECTOR).to_le_bytes());
        entries[off + 40..off + 48].copy_from_slice(&((start + size) / SECTOR - 1).to_le_bytes());
        for (j, ch) in name.encode_utf16().enumerate() {
            entries[off + 56 + j * 2..off + 58 + j * 2].copy_from_slice(&ch.to_le_bytes());
        }
    }
    let entries_crc = crate::zip::crc32(&entries);

    let header = |current_lba: u64, backup_lba: u64, entries_lba: u64| -> Vec<u8> {
        let mut h = vec![0u8; SECTOR as usize];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x00010000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&current_lba.to_le_bytes());
        h[32..40].copy_from_slice(&backup_lba.to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes());
        h[48..56].copy_from_slice(&(total_sectors - 34).to_le_bytes());
        h[56..72].copy_from_slice(&disk_guid_bytes);
        h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let crc = crate::zip::crc32(&h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        h
    };

    let mut mbr = vec![0u8; SECTOR as usize];
    mbr[446 + 4] = 0xEE;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    let mbr_size = (total_sectors - 1).min(0xFFFF_FFFF) as u32;
    mbr[446 + 12..446 + 16].copy_from_slice(&mbr_size.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    let write_at = |dev: &mut std::fs::File, offset: u64, data: &[u8]| -> Result<(), String> {
        dev.seek(SeekFrom::Start(offset))
            .and_then(|_| dev.write_all(data))
            .map_err(|e| format!("GPT書き込み失敗: {e}"))
    };
    write_at(&mut dev, 0, &mbr)?;
    write_at(&mut dev, SECTOR, &header(1, total_sectors - 1, 2))?;
    write_at(&mut dev, 2 * SECTOR, &entries)?;
    write_at(&mut dev, (total_sectors - 33) * SECTOR, &entries)?;
    write_at(
        &mut dev,
        (total_sectors - 1) * SECTOR,
        &header(total_sectors - 1, 1, total_sectors - 33),
    )?;
    dev.sync_all().map_err(|e| format!("GPT同期失敗: {e}"))?;
    log_line(format!("GPT written, disk guid {disk_guid_text}"));
    Ok(disk_guid_text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_fits_min_disk() {
        let l = plan_layout(MIN_DISK_BYTES);
        assert_eq!(l.esp.1, ESP_BYTES);
        assert!(l.data.1 > 512 * 1024 * 1024);
        assert!(l.data.0 + l.data.1 <= MIN_DISK_BYTES);
    }

    #[test]
    fn marker_version_parse() {
        let dir = std::env::temp_dir().join(format!("yado-marker-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("YADOOS-ISO.TXT"), "YadoOS ISO\nversion=0.5.1\n").unwrap();
        assert_eq!(marker_version(&dir).as_deref(), Some("0.5.1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn part_dev_naming() {
        assert_eq!(part_dev("sda", 1), "/dev/sda1");
        assert_eq!(part_dev("nvme0n1", 2), "/dev/nvme0n1p2");
        assert_eq!(part_dev("vdb", 2), "/dev/vdb2");
    }
}
