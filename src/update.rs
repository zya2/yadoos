//! OS update mechanism: A/B boot slots on the ESP.
//!
//!   EFI/BOOT/BOOTX64.EFI            systemd-boot
//!   loader/loader.conf              default entry = active slot
//!   loader/entries/yadoos-a.conf    slot A (yadoos.slot=a)
//!   loader/entries/yadoos-b.conf    slot B (yadoos.slot=b)
//!   loader/entries/yadoos-fallback.conf / yadoos-nogui.conf
//!   slots/a/{vmlinuz,initramfs.cpio.gz,version.txt}
//!   slots/b/{...}
//!   yadoos/update-state.conf        current/previous/pending/tries
//!
//! Applying an update package (zip: manifest.txt + vmlinuz +
//! initramfs.cpio.gz, SHA-256 in the manifest) writes the
//! inactive slot, verifies hashes by re-reading, then points the
//! bootloader default at it with pending=<slot>, tries=0.
//! VM disks, config, templates and the TLS certificate live
//! on /data and are untouched by updates and rollbacks.
//!
//! Boot health: a pending slot gets exactly two attempts
//! (tries counts previous unhealthy boots; a 120s watchdog
//! reboots a pending slot whose web GUI never listens). Once
//! the web GUI is listening the slot is marked good
//! (current=<slot>, pending cleared, slots/<slot>/slot.ok).
//! Honest limit: a kernel panic before init runs cannot count
//! tries; the boot menu always keeps both slot entries plus
//! fallback/nogui for manual recovery.
//!
//! A/B update works from v0.1.0 onward: the update package is
//! written to the inactive slot only, never in place. This is
//! the direct answer to in-place dist-upgrade failures.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Default)]
pub struct UpdateStatus {
    pub booted_slot: String, // "a" | "b" | ""
    pub current_slot: String,
    pub previous_slot: String,
    pub pending_slot: String,
    pub version_a: String,
    pub version_b: String,
    pub last_result: String,
    pub available: bool,
}

static CACHE: Mutex<Option<UpdateStatus>> = Mutex::new(None);
static ESP_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn esp_lock() -> &'static Mutex<()> {
    ESP_LOCK.get_or_init(|| Mutex::new(()))
}

pub fn booted_slot() -> String {
    match crate::sys::cmdline_token("yadoos.slot").as_deref() {
        Some("a") => "a".into(),
        Some("b") => "b".into(),
        _ => String::new(),
    }
}

/// Pending-slot boot accounting (pure, unit-tested): exactly
/// two attempts. tries=0 -> attempt 1, tries=1 -> attempt 2,
/// tries>=2 -> both attempts failed, roll back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingAction {
    Try(u32),
    Rollback,
}

pub fn pending_boot_action(tries: u32) -> PendingAction {
    if tries >= 2 {
        PendingAction::Rollback
    } else {
        PendingAction::Try(tries + 1)
    }
}

/// A slot is complete only with both payloads >1MiB and a
/// version; slot.ok is required unless the slot is state-proven
/// (current/previous on pre-v0.5.4 disks may lack the marker).
pub fn slot_complete(esp: &Path, slot: &str, proven: bool) -> bool {
    let dir = esp.join(format!("slots/{slot}"));
    let big = |name: &str| {
        std::fs::metadata(dir.join(name))
            .map(|m| m.len() > 1024 * 1024)
            .unwrap_or(false)
    };
    big("vmlinuz")
        && big("initramfs.cpio.gz")
        && std::fs::read_to_string(dir.join("version.txt"))
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
        && (proven || dir.join("slot.ok").exists())
}

fn other(slot: &str) -> &'static str {
    if slot == "a" {
        "b"
    } else {
        "a"
    }
}

/// The ESP device on the boot disk (label YADOESP). Never an
/// arbitrary other disk's ESP: with a known boot disk only its
/// ESP qualifies; with an unknown boot disk only a sole ESP
/// qualifies. Anything else is ambiguous and refused.
fn find_esp_dev() -> Option<String> {
    let boot = crate::installer::boot_disk();
    let mut candidates = Vec::new();
    for (name, path, label) in crate::sys::scan_partitions_pub() {
        if label == crate::sys::ESP_LABEL {
            if let Some(b) = &boot {
                if crate::sys::parent_disk(&name) == *b {
                    return Some(path);
                }
            } else {
                candidates.push(path);
            }
        }
    }
    if candidates.len() == 1 {
        candidates.into_iter().next()
    } else {
        None
    }
}

fn sync_dir(path: &Path) {
    if let Ok(dir) = std::fs::File::open(path) {
        let _ = dir.sync_all();
    }
}

/// Write via tmp+rename with file and directory sync, so a
/// power cut cannot leave a torn loader entry/state file.
fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("フォルダ作成失敗: {e}"))?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp)
            .map_err(|e| format!("{} 書き込み失敗: {e}", path.display()))?;
        f.write_all(data)
            .map_err(|e| format!("{} 書き込み失敗: {e}", path.display()))?;
        f.sync_all()
            .map_err(|e| format!("{} 同期失敗: {e}", path.display()))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{} 置換失敗: {e}", path.display()))?;
    if let Some(parent) = path.parent() {
        sync_dir(parent);
    }
    Ok(())
}

const ESP_MNT: &str = "/mnt/yadoos-esp";

fn with_esp<T>(read_only: bool, f: impl FnOnce(&Path) -> Result<T, String>) -> Result<T, String> {
    let _guard = esp_lock().lock().unwrap();
    let dev = find_esp_dev().ok_or("ESP（YADOESP）が見つかりません")?;
    let mnt = PathBuf::from(ESP_MNT);
    let _ = std::fs::create_dir_all(&mnt);
    let flags = crate::sys::MS_NOSUID
        | crate::sys::MS_NODEV
        | crate::sys::MS_NOEXEC
        | if read_only {
            crate::sys::MS_RDONLY
        } else {
            crate::sys::MS_SYNCHRONOUS
        };
    if !crate::sys::mount_fs(
        &dev,
        ESP_MNT,
        "vfat",
        flags,
        Some("iocharset=utf8,umask=022"),
    ) {
        return Err(format!("ESP {dev} をマウントできません"));
    }
    let result = f(&mnt);
    if !read_only {
        crate::sys::sync_disks();
    }
    let _ = crate::sys::umount_fs(ESP_MNT);
    result
}

#[derive(Clone, Debug, Default)]
struct State {
    current: String,
    previous: String,
    pending: String,
    tries: u32,
    version_a: String,
    version_b: String,
    last_result: String,
}

fn read_state(esp: &Path) -> State {
    let mut st = State::default();
    if let Ok(text) = std::fs::read_to_string(esp.join("yadoos/update-state.conf")) {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k.trim() {
                    "current" => st.current = v.trim().into(),
                    "previous" => st.previous = v.trim().into(),
                    "pending" => st.pending = v.trim().into(),
                    "tries" => st.tries = v.trim().parse().unwrap_or(0),
                    "last_result" => st.last_result = v.trim().into(),
                    _ => {}
                }
            }
        }
    }
    // version.txt files are the ground truth per slot.
    for (slot, field) in [("a", &mut st.version_a), ("b", &mut st.version_b)] {
        if let Ok(v) = std::fs::read_to_string(esp.join(format!("slots/{slot}/version.txt"))) {
            *field = v.trim().to_string();
        }
    }
    st
}

fn write_state(esp: &Path, st: &State) -> Result<(), String> {
    let dir = esp.join("yadoos");
    std::fs::create_dir_all(&dir).map_err(|e| format!("yadoosフォルダ作成失敗: {e}"))?;
    let text = format!(
        "# YadoOS A/B update state\ncurrent={}\nprevious={}\npending={}\ntries={}\nversion_a={}\nversion_b={}\nlast_result={}\n",
        st.current, st.previous, st.pending, st.tries, st.version_a, st.version_b,
        st.last_result
    );
    write_atomic(&dir.join("update-state.conf"), text.as_bytes())
        .map_err(|e| format!("更新状態の保存失敗: {e}"))
}

fn disk_token(esp: &Path) -> Option<String> {
    // Preserve an existing yadoos.disk= token from current entries.
    let entries = esp.join("loader/entries");
    if let Ok(read) = std::fs::read_dir(&entries) {
        for entry in read.filter_map(|e| e.ok()) {
            if let Ok(text) = std::fs::read_to_string(entry.path()) {
                for tok in text.split_whitespace() {
                    if let Some(guid) = tok.strip_prefix("yadoos.disk=") {
                        return Some(guid.to_string());
                    }
                }
            }
        }
    }
    None
}

fn entry_text(title: &str, slot: &str, extra: &str, disk: &Option<String>) -> String {
    let disk = disk
        .as_ref()
        .map(|g| format!(" yadoos.disk={g}"))
        .unwrap_or_default();
    // Preserve the automated-test PIN hook across updates when it
    // was set on the running kernel command line (never in shipped
    // entries; see web::spawn).
    let disk = match crate::sys::cmdline_token("yadoos.testpin")
        .filter(|p| p.len() == 6 && p.chars().all(|c| c.is_ascii_digit()))
    {
        Some(pin) => format!("{disk} yadoos.testpin={pin}"),
        None => disk,
    };
    format!(
        "title {title}\nlinux /slots/{slot}/vmlinuz\ninitrd /slots/{slot}/initramfs.cpio.gz\noptions console=tty0 console=ttyS0,115200 quiet loglevel=3 intel_iommu=on amd_iommu=on iommu=pt kvm-intel.nested=1 kvm-amd.nested=1{extra} yadoos.slot={slot}{disk}\n"
    )
}

/// Rewrite loader entries + default for the given default slot.
fn write_entries(esp: &Path, default_slot: &str, st: &State) -> Result<(), String> {
    let entries = esp.join("loader/entries");
    std::fs::create_dir_all(&entries).map_err(|e| format!("loaderフォルダ作成失敗: {e}"))?;
    let disk = disk_token(esp);
    for (slot, version) in [("a", &st.version_a), ("b", &st.version_b)] {
        if esp.join(format!("slots/{slot}/vmlinuz")).exists() {
            let title = if version.is_empty() {
                format!("YadoOS (slot {})", slot.to_ascii_uppercase())
            } else {
                format!("YadoOS v{version} (slot {})", slot.to_ascii_uppercase())
            };
            write_atomic(
                &entries.join(format!("yadoos-{slot}.conf")),
                entry_text(&title, slot, "", &disk).as_bytes(),
            )
            .map_err(|e| format!("ブートエントリ書き込み失敗: {e}"))?;
        }
    }
    let ver = if default_slot == "a" {
        &st.version_a
    } else {
        &st.version_b
    };
    let title = if ver.is_empty() {
        "YadoOS".to_string()
    } else {
        format!("YadoOS v{ver}")
    };
    write_atomic(
        &entries.join("yadoos-fallback.conf"),
        entry_text(
            &format!("{title} fallback (noapic)"),
            default_slot,
            " noapic",
            &disk,
        )
        .as_bytes(),
    )
    .map_err(|e| format!("ブートエントリ書き込み失敗: {e}"))?;
    write_atomic(
        &entries.join("yadoos-nogui.conf"),
        entry_text(
            &format!("{title} nogui (text console)"),
            default_slot,
            " yadoos.nogui",
            &disk,
        )
        .as_bytes(),
    )
    .map_err(|e| format!("ブートエントリ書き込み失敗: {e}"))?;
    let loader = esp.join("loader");
    write_atomic(
        &loader.join("loader.conf"),
        format!("timeout 0\ndefault yadoos-{default_slot}.conf\nconsole-mode max\n").as_bytes(),
    )
    .map_err(|e| format!("loader.conf書き込み失敗: {e}"))?;
    Ok(())
}

pub fn status_cached() -> UpdateStatus {
    if let Some(s) = CACHE.lock().unwrap().clone() {
        return s;
    }
    refresh_status()
}

pub fn refresh_status() -> UpdateStatus {
    if crate::sys::live_mode_requested() {
        let status = UpdateStatus {
            booted_slot: booted_slot(),
            last_result: "ISOライブモードのためA/B更新は使えません（先にインストールしてください）".into(),
            ..Default::default()
        };
        *CACHE.lock().unwrap() = Some(status.clone());
        return status;
    }
    let booted = booted_slot();
    let mut status = UpdateStatus {
        booted_slot: booted.clone(),
        ..Default::default()
    };
    match with_esp(true, |esp| Ok(read_state(esp))) {
        Ok(st) => {
            status.available = true;
            status.current_slot = st.current;
            status.previous_slot = st.previous;
            status.pending_slot = st.pending;
            status.version_a = st.version_a;
            status.version_b = st.version_b;
            status.last_result = st.last_result;
        }
        Err(e) => {
            status.last_result = e;
        }
    }
    *CACHE.lock().unwrap() = Some(status.clone());
    status
}

/// Early-boot health accounting. Called once from init after
/// persistence is mounted. May reboot back to the previous slot.
pub fn boot_check() {
    if crate::sys::live_mode_requested() {
        refresh_status();
        return;
    }
    let booted = booted_slot();
    if booted.is_empty() {
        return;
    }
    let result = with_esp(false, |esp| {
        let mut st = read_state(esp);
        if st.pending == booted {
            match pending_boot_action(st.tries) {
                PendingAction::Rollback => {
                    let previous = if st.previous == "a" || st.previous == "b" {
                        st.previous.clone()
                    } else {
                        other(&booted).to_string()
                    };
                    st.last_result = format!(
                        "slot {booted} failed to reach health twice; rolled back to slot {previous}"
                    );
                    st.pending.clear();
                    st.tries = 0;
                    st.current = previous.clone();
                    // Flip the loader default FIRST (audit
                    // B-H1): power loss after this boots the
                    // previous slot while state still says
                    // pending; mark_good then cancels pending
                    // and aligns. The reverse order could boot
                    // the bad slot with accounting already gone.
                    write_entries(esp, &previous, &st)?;
                    crate::sys::sync_disks();
                    write_state(esp, &st)?;
                    return Ok(Some(previous));
                }
                PendingAction::Try(n) => {
                    st.tries = n;
                    write_state(esp, &st)?;
                    println!("[update] booting pending slot {booted} (try {})", st.tries);
                }
            }
        }
        Ok(None)
    });
    match result {
        Ok(Some(previous)) => {
            eprintln!(
                "[update] pending slot {booted} unhealthy; rolling back to {previous} and rebooting"
            );
            crate::sys::sync_disks();
            std::thread::sleep(std::time::Duration::from_secs(1));
            let _ = crate::sys::reboot();
        }
        Ok(None) => {}
        Err(e) => eprintln!("[update] boot check skipped: {e}"),
    }
    refresh_status();
}

/// Mark the booted slot good once the web GUI is listening
/// (health = init + network + web GUI reached).
pub fn spawn_mark_good() {
    if crate::sys::live_mode_requested() {
        return;
    }
    std::thread::spawn(|| {
        for _ in 0..240 {
            if crate::web::listening() {
                mark_good();
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        eprintln!("[update] web GUI never listened; slot not marked good");
        // Watchdog: a pending slot that never reaches health
        // reboots so boot_check can count the attempt and roll
        // back after two. A confirmed slot never auto-reboots.
        let booted = booted_slot();
        if !booted.is_empty() {
            let pending = with_esp(true, |esp| Ok(read_state(esp).pending)).unwrap_or_default();
            if pending == booted {
                eprintln!(
                    "[update] pending slot {booted} unhealthy for 120s; rebooting for rollback accounting"
                );
                crate::sys::sync_disks();
                std::thread::sleep(std::time::Duration::from_secs(1));
                let _ = crate::sys::reboot();
            }
        }
    });
}

fn mark_good() {
    let booted = booted_slot();
    if booted.is_empty() {
        return;
    }
    let result = with_esp(false, |esp| {
        let mut st = read_state(esp);
        let slot_ok = esp.join(format!("slots/{booted}/slot.ok"));
        if st.current == booted && st.pending.is_empty() {
            // Still ensure the health marker exists.
            if !slot_ok.exists() {
                let _ = write_atomic(
                    &slot_ok,
                    format!("v{}\n", crate::state::VERSION).as_bytes(),
                );
            }
            return Ok(false);
        }
        // Covers pending==booted (normal confirm) and pending
        // being the OTHER slot (booted healthy old slot after a
        // rollback flip / manual menu choice): pending is
        // cancelled and the loader default is aligned to the
        // booted slot, entries first (audit B-H1).
        let old = if !st.current.is_empty() && st.current != booted {
            st.current.clone()
        } else if st.previous != booted {
            st.previous.clone()
        } else {
            String::new()
        };
        if (old == "a" || old == "b") && old != booted {
            st.previous = old;
        }
        st.current = booted.clone();
        st.pending.clear();
        st.tries = 0;
        st.last_result = format!("slot {booted} v{} marked good", crate::state::VERSION);
        write_entries(esp, &booted, &st)?;
        crate::sys::sync_disks();
        write_state(esp, &st)?;
        let _ = write_atomic(
            &slot_ok,
            format!("v{}\n", crate::state::VERSION).as_bytes(),
        );
        Ok(true)
    });
    match result {
        Ok(true) => {
            crate::state::log_line(format!(
                "[update] slot {booted} v{} の起動成功を確認しました",
                crate::state::VERSION
            ));
            refresh_status();
        }
        Ok(false) => {}
        Err(e) => eprintln!("[update] mark good failed: {e}"),
    }
}

// ------------------------------------------------------------- package -----

pub struct Package {
    pub version: String,
    pub kernel: Vec<u8>,
    pub initramfs: Vec<u8>,
}

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let mut parts = s.trim().trim_start_matches('v').split('.');
    let a: u32 = parts.next()?.parse().ok()?;
    let b: u32 = parts.next()?.parse().ok()?;
    let c: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((a, b, c))
}

/// Validate an update package zip: manifest with version +
/// SHA-256 of both payloads, hashes verified here.
pub fn parse_package(bytes: &[u8], force: bool) -> Result<Package, String> {
    let mut entries = crate::zip::read_zip(bytes)?;
    // Move payloads out instead of cloning (no double memory
    // hold of kernel+initramfs).
    let mut find = |name: &str| {
        entries
            .iter()
            .position(|e| e.name == name || e.name.ends_with(&format!("/{name}")))
            .map(|i| entries.remove(i).data)
    };
    let manifest = find("manifest.txt").ok_or("manifest.txt がありません")?;
    let manifest = String::from_utf8_lossy(&manifest).into_owned();
    let mut version = String::new();
    let mut kernel_sha = String::new();
    let mut initramfs_sha = String::new();
    for line in manifest.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "version" => version = v.trim().into(),
                "vmlinuz_sha256" => kernel_sha = v.trim().to_ascii_lowercase(),
                "initramfs_sha256" => initramfs_sha = v.trim().to_ascii_lowercase(),
                _ => {}
            }
        }
    }
    let pkg_ver = parse_version(&version)
        .ok_or_else(|| format!("manifestのversionが不正です: {version:?}"))?;
    let cur_ver = parse_version(crate::state::VERSION).unwrap_or((0, 0, 0));
    if pkg_ver < cur_ver && !force {
        return Err(format!(
            "v{version} は現在の v{} より古いです（ダウングレードは強制オプションが必要です）",
            crate::state::VERSION
        ));
    }
    let kernel = find("vmlinuz").ok_or("vmlinuz がありません")?;
    let initramfs = find("initramfs.cpio.gz").ok_or("initramfs.cpio.gz がありません")?;
    if kernel.len() < 1024 * 1024 || initramfs.len() < 1024 * 1024 {
        return Err("カーネル/initramfsが小さすぎます（破損の疑い）".into());
    }
    if sha256_hex(&kernel) != kernel_sha {
        return Err("vmlinuz のSHA-256がmanifestと一致しません".into());
    }
    if sha256_hex(&initramfs) != initramfs_sha {
        return Err("initramfs.cpio.gz のSHA-256がmanifestと一致しません".into());
    }
    Ok(Package {
        version,
        kernel,
        initramfs,
    })
}

fn write_slot_file(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("フォルダ作成失敗: {e}"))?;
    }
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)
            .map_err(|e| format!("{} 書き込み失敗: {e}", path.display()))?;
        f.write_all(data)
            .map_err(|e| format!("{} 書き込み失敗: {e}", path.display()))?;
        f.sync_all()
            .map_err(|e| format!("{} 同期失敗: {e}", path.display()))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{} 置換失敗: {e}", path.display()))?;
    if let Some(parent) = path.parent() {
        sync_dir(parent);
    }
    Ok(())
}

/// Apply a validated package to the inactive slot and make it
/// the next boot. Returns a Japanese summary; caller offers
/// reboot.
pub fn apply_package(pkg: &Package) -> Result<String, String> {
    if crate::sys::live_mode_requested() {
        return Err(
            "ISOライブモードではA/B更新を適用できません。先に内蔵ディスクへインストールしてください"
                .into(),
        );
    }
    let booted = booted_slot();
    if booted != "a" && booted != "b" {
        return Err(
            "起動スロットが不明なため更新を適用できません（ブートメニューからスロットを選んで起動してください）"
                .into(),
        );
    }
    let summary = with_esp(false, |esp| {
        let mut st = read_state(esp);
        if !st.pending.is_empty() {
            return Err(format!(
                "スロット{}への更新が未確定（pending）のため新しい更新は適用できません。再起動して確定するか、ロールバックしてください",
                st.pending.to_ascii_uppercase()
            ));
        }
        let current = booted.clone();
        let target = other(&current).to_string();
        // ESP free-space check before writing (audit B-M7):
        // replacing the target payload frees its current size.
        let existing: u64 = ["vmlinuz", "initramfs.cpio.gz"]
            .iter()
            .map(|f| {
                std::fs::metadata(esp.join(format!("slots/{target}/{f}")))
                    .map(|m| m.len())
                    .unwrap_or(0)
            })
            .sum();
        let needed = (pkg.kernel.len() as u64 + pkg.initramfs.len() as u64)
            .saturating_sub(existing)
            + 16 * 1024 * 1024;
        let free = crate::vm::statvfs_free_bytes(esp);
        if free > 0 && free < needed {
            return Err(format!(
                "ESPの空き容量が不足しています（必要 約{}MiB、空き 約{}MiB）",
                needed / (1024 * 1024),
                free / (1024 * 1024)
            ));
        }
        // Invalidate the target slot BEFORE overwriting: a torn
        // slot must never look complete (audit B-M7).
        let _ = std::fs::remove_file(esp.join(format!("slots/{target}/slot.ok")));
        let _ = std::fs::remove_file(esp.join(format!("slots/{target}/version.txt")));
        crate::sys::sync_disks();
        // Write + verify the inactive slot; version.txt last.
        write_slot_file(&esp.join(format!("slots/{target}/vmlinuz")), &pkg.kernel)?;
        write_slot_file(
            &esp.join(format!("slots/{target}/initramfs.cpio.gz")),
            &pkg.initramfs,
        )?;
        for (file, want) in [
            ("vmlinuz", sha256_hex(&pkg.kernel)),
            ("initramfs.cpio.gz", sha256_hex(&pkg.initramfs)),
        ] {
            let data = std::fs::read(esp.join(format!("slots/{target}/{file}")))
                .map_err(|e| format!("検証用読み戻し失敗: {e}"))?;
            if sha256_hex(&data) != want {
                return Err(format!("スロット{target}の{file}検証に失敗しました"));
            }
        }
        write_slot_file(
            &esp.join(format!("slots/{target}/version.txt")),
            format!("{}\n", pkg.version).as_bytes(),
        )?;
        if target == "a" {
            st.version_a = pkg.version.clone();
        } else {
            st.version_b = pkg.version.clone();
        }
        st.previous = current.clone();
        st.pending = target.clone();
        st.tries = 0;
        st.last_result = format!("v{} written to slot {target}, pending reboot", pkg.version);
        let _ = std::fs::remove_file(esp.join(format!("slots/{target}/slot.ok")));
        // Pending state is written and synced BEFORE the loader
        // default flips: a power cut in between must not boot
        // the new slot without rollback accounting.
        write_state(esp, &st)?;
        crate::sys::sync_disks();
        write_entries(esp, &target, &st)?;
        Ok(format!(
            "v{} をスロット{}に書き込みました。再起動すると新しいスロットで起動し、Web GUIが上がれば確定します（失敗が続けば自動でスロット{}へ戻ります）。設定・履歴・証明書はそのままです。",
            pkg.version,
            target.to_ascii_uppercase(),
            current.to_ascii_uppercase()
        ))
    })?;
    crate::state::log_line(format!("[update] {summary}"));
    refresh_status();
    Ok(summary)
}

/// Roll back: cancel a pending update, or make the previous
/// slot the next boot.
pub fn rollback() -> Result<String, String> {
    if crate::sys::live_mode_requested() {
        return Err(
            "ISOライブモードではロールバックできません。先に内蔵ディスクへインストールしてください"
                .into(),
        );
    }
    let booted = booted_slot();
    let summary = with_esp(false, |esp| {
        let mut st = read_state(esp);
        if !st.pending.is_empty() && st.pending != booted {
            let pending = st.pending.clone();
            let back = if booted == "a" || booted == "b" {
                booted.clone()
            } else {
                st.current.clone()
            };
            st.pending.clear();
            st.tries = 0;
            st.current = back.clone();
            st.last_result = format!("pending slot {pending} cancelled by user");
            // Loader default first (audit B-H1): power loss
            // after the flip boots `back`; state still saying
            // pending is reconciled by mark_good.
            write_entries(esp, &back, &st)?;
            crate::sys::sync_disks();
            write_state(esp, &st)?;
            return Ok(format!(
                "保留中のスロット{}への更新を取り消しました。次回もスロット{}で起動します。",
                pending.to_ascii_uppercase(),
                back.to_ascii_uppercase()
            ));
        }
        let target = if st.previous == "a" || st.previous == "b" {
            st.previous.clone()
        } else if booted == "a" || booted == "b" {
            other(&booted).to_string()
        } else {
            return Err("戻り先のスロットがありません".into());
        };
        let proven = st.current == target || st.previous == target;
        if !slot_complete(esp, &target, proven) {
            return Err(format!(
                "スロット{}は不完全なためロールバックできません（書き込み途中で電源が切れた可能性があります）",
                target.to_ascii_uppercase()
            ));
        }
        let ver = if target == "a" {
            &st.version_a
        } else {
            &st.version_b
        }
        .clone();
        st.previous = if booted.is_empty() {
            st.current.clone()
        } else {
            booted.clone()
        };
        st.pending = target.clone();
        st.tries = 0;
        st.last_result = format!("manual rollback to slot {target} v{ver}");
        write_state(esp, &st)?;
        crate::sys::sync_disks();
        write_entries(esp, &target, &st)?;
        Ok(format!(
            "スロット{}（v{}）へロールバックします。再起動してください。設定・履歴・証明書はそのままです。",
            target.to_ascii_uppercase(),
            if ver.is_empty() { "?".into() } else { ver }
        ))
    })?;
    crate::state::log_line(format!("[update] {summary}"));
    refresh_status();
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parse_and_order() {
        assert_eq!(parse_version("0.3.0"), Some((0, 3, 0)));
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));
        assert!(parse_version("0.3").is_none());
        assert!(parse_version("x.y.z").is_none());
        assert!(parse_version("0.3.0").unwrap() > parse_version("0.2.2").unwrap());
    }

    #[test]
    fn pending_tries_exactly_two_attempts() {
        assert_eq!(pending_boot_action(0), PendingAction::Try(1));
        assert_eq!(pending_boot_action(1), PendingAction::Try(2));
        assert_eq!(pending_boot_action(2), PendingAction::Rollback);
        assert_eq!(pending_boot_action(9), PendingAction::Rollback);
    }

    #[test]
    fn slot_completeness() {
        let dir = std::env::temp_dir().join(format!(
            "yadoos-slot-test-{}",
            std::process::id()
        ));
        let slot = dir.join("slots/b");
        std::fs::create_dir_all(&slot).unwrap();
        assert!(!slot_complete(&dir, "b", true));
        std::fs::write(slot.join("vmlinuz"), vec![0u8; 1024 * 1024 + 1]).unwrap();
        std::fs::write(slot.join("initramfs.cpio.gz"), vec![0u8; 1024 * 1024 + 1]).unwrap();
        assert!(!slot_complete(&dir, "b", true)); // no version yet
        std::fs::write(slot.join("version.txt"), "0.5.4\n").unwrap();
        assert!(slot_complete(&dir, "b", true));
        assert!(!slot_complete(&dir, "b", false)); // no slot.ok
        std::fs::write(slot.join("slot.ok"), "v0.5.4\n").unwrap();
        assert!(slot_complete(&dir, "b", false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sha256_known() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
