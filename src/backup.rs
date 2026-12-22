//! VM backup / restore (v0.5.0).
//!
//! Archive format: uncompressed ustar (`.yadobak.tar`) so it can
//! be inspected with any tar tool, containing:
//!   manifest.txt   key=value metadata + per-file SHA-256
//!   vm.conf        declarative config fragment (this VM only)
//!   disk<i>.qcow2  converted (compressed) disk images
//!   nvram.fd       UEFI variables when present
//!   yadoos.conf    full config (config-only archives)
//!
//! Consistency: stopped VM = "stopped" (exact). Running VM =
//! live drive-backup job per disk = "live-crash-consistent"
//! (like a power cut at backup start; guest FS journal replay
//! may run on restore). Memory state is never included.
//! Multi-disk live backups capture each disk at a slightly
//! different instant and NVRAM is copied afterwards, so the set
//! is crash-consistent per disk, not atomically consistent
//! across disks/NVRAM (noted in the manifest as well).
//! Attached library disks are copied in and restored as the
//! VM's own disks (labeled in the manifest).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::ops;
use crate::settings;
use crate::state;
use crate::vm::{self, VmDef};

#[derive(Clone, Debug)]
pub struct BackupInfo {
    pub name: String,
    pub vm_id: u32, // 0 = config-only
    pub vm_name: String,
    pub created: i64,
    pub bytes: u64,
    pub consistency: String,
    pub kind: String, // "vm" | "config"
}

pub fn backups_dir() -> PathBuf {
    vm::data_dir().join("backups")
}

pub fn valid_backup_name(name: &str) -> bool {
    name.ends_with(".yadobak.tar")
        && name.len() <= 80
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !name.contains("..")
}

pub fn list_backups() -> Vec<BackupInfo> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(backups_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !valid_backup_name(&name) {
                continue;
            }
            // vm<id>-<unix>-<seq>.yadobak.tar / config-<unix>-<seq>...
            // Created time comes from file mtime, not the filename:
            // retention must not trust a renamed/forged timestamp
            // (audit A-M4). Filename is only a fallback.
            let stem = name.trim_end_matches(".yadobak.tar");
            let parts: Vec<&str> = stem.split('-').collect();
            let name_created = parts.get(1).and_then(|v| v.parse().ok()).unwrap_or(0);
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let created = if mtime > 0 { mtime } else { name_created };
            let vm_id = if parts.first() == Some(&"config") {
                0
            } else {
                parts
                    .first()
                    .and_then(|v| v.strip_prefix("vm"))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0)
            };
            // Read manifest head for name/consistency (cheap: first
            // tar entry is manifest.txt by construction).
            let (vm_name, consistency, kind) = read_manifest_head(&entry.path())
                .map(|m| {
                    (
                        m.get("vm_name").cloned().unwrap_or_default(),
                        m.get("consistency").cloned().unwrap_or_default(),
                        m.get("kind").cloned().unwrap_or_else(|| "vm".into()),
                    )
                })
                .unwrap_or_default();
            out.push(BackupInfo {
                name,
                vm_id,
                vm_name,
                created,
                bytes: entry.metadata().map(|m| m.len()).unwrap_or(0),
                consistency,
                kind,
            });
        }
    }
    out.sort_by(|a, b| b.created.cmp(&a.created).then(b.name.cmp(&a.name)));
    out
}

pub fn backups_total_bytes() -> u64 {
    list_backups().iter().map(|b| b.bytes).sum()
}

// ------------------------------------------------------------ tar ----

fn tar_header(name: &str, size: u64) -> [u8; 512] {
    let mut h = [0u8; 512];
    let name_bytes = name.as_bytes();
    h[..name_bytes.len().min(100)].copy_from_slice(&name_bytes[..name_bytes.len().min(100)]);
    let put_octal = |h: &mut [u8; 512], off: usize, len: usize, value: u64| {
        let text = format!("{:0width$o}", value, width = len - 1);
        h[off..off + len - 1].copy_from_slice(text.as_bytes());
        h[off + len - 1] = 0;
    };
    put_octal(&mut h, 100, 8, 0o644);
    put_octal(&mut h, 108, 8, 0);
    put_octal(&mut h, 116, 8, 0);
    if size < 0o77777777777 {
        put_octal(&mut h, 124, 12, size);
    } else {
        // GNU base-256 size for >8GiB entries.
        h[124] = 0x80;
        h[124 + 4..124 + 12].copy_from_slice(&size.to_be_bytes());
    }
    put_octal(&mut h, 136, 12, state::unix_now().max(0) as u64);
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    // Checksum: sum with checksum field as spaces.
    for b in &mut h[148..156] {
        *b = b' ';
    }
    let sum: u32 = h.iter().map(|b| *b as u32).sum();
    let text = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(text.as_bytes());
    h
}

fn tar_write_file<W: Write>(w: &mut W, name: &str, path: &Path) -> Result<(), String> {
    let size = std::fs::metadata(path)
        .map_err(|e| format!("{} を読めません: {e}", path.display()))?
        .len();
    w.write_all(&tar_header(name, size))
        .map_err(|e| format!("アーカイブ書き込み失敗: {e}"))?;
    let mut f = std::fs::File::open(path).map_err(|e| format!("{} を開けません: {e}", path.display()))?;
    std::io::copy(&mut f, w).map_err(|e| format!("アーカイブ書き込み失敗: {e}"))?;
    let pad = (512 - (size % 512)) % 512;
    if pad > 0 {
        w.write_all(&vec![0u8; pad as usize])
            .map_err(|e| format!("アーカイブ書き込み失敗: {e}"))?;
    }
    Ok(())
}

fn tar_write_bytes<W: Write>(w: &mut W, name: &str, data: &[u8]) -> Result<(), String> {
    w.write_all(&tar_header(name, data.len() as u64))
        .map_err(|e| format!("アーカイブ書き込み失敗: {e}"))?;
    w.write_all(data)
        .map_err(|e| format!("アーカイブ書き込み失敗: {e}"))?;
    let pad = (512 - (data.len() % 512)) % 512;
    if pad > 0 {
        w.write_all(&vec![0u8; pad])
            .map_err(|e| format!("アーカイブ書き込み失敗: {e}"))?;
    }
    Ok(())
}

struct TarEntry {
    name: String,
    size: u64,
    data_offset: u64,
}

fn tar_parse_header(h: &[u8; 512]) -> Result<Option<(String, u64, u8)>, String> {
    if h.iter().all(|b| *b == 0) {
        return Ok(None);
    }
    let name = String::from_utf8_lossy(&h[..100])
        .trim_end_matches('\0')
        .to_string();
    let size = if h[124] & 0x80 != 0 {
        // GNU base-256: 0x80 marks a positive value in the
        // remaining 11 bytes. Reject negatives (0xff...) and
        // values that overflow u64 instead of wrapping.
        if h[124] != 0x80 || h[125..128].iter().any(|b| *b != 0) {
            return Err(format!("アーカイブ内のサイズが異常です: {name}"));
        }
        let mut v = 0u64;
        for b in &h[128..136] {
            v = (v << 8) | *b as u64;
        }
        v
    } else {
        let text = String::from_utf8_lossy(&h[124..136]);
        u64::from_str_radix(text.trim_matches(['\0', ' ']), 8)
            .map_err(|_| format!("アーカイブ内のサイズが異常です: {name}"))?
    };
    Ok(Some((name, size, h[156])))
}

fn tar_list(path: &Path) -> Result<Vec<TarEntry>, String> {
    use std::io::{Seek, SeekFrom};
    let mut f = std::fs::File::open(path).map_err(|e| format!("アーカイブを開けません: {e}"))?;
    let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut out = Vec::new();
    let mut offset = 0u64;
    loop {
        if offset + 512 > file_len {
            break;
        }
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| format!("アーカイブ読み取り失敗: {e}"))?;
        let mut h = [0u8; 512];
        f.read_exact(&mut h)
            .map_err(|e| format!("アーカイブ読み取り失敗: {e}"))?;
        let Some((name, size, typeflag)) = tar_parse_header(&h)? else {
            break;
        };
        if offset
            .checked_add(512)
            .and_then(|o| o.checked_add(size))
            .map(|end| end > file_len)
            .unwrap_or(true)
        {
            return Err(format!(
                "アーカイブが途中で切れています（{name} のデータがありません）"
            ));
        }
        if name.contains("..") || name.starts_with('/') || name.contains('\\') {
            return Err(format!("アーカイブ内の不正なパス: {name}"));
        }
        if typeflag != b'0' && typeflag != 0 {
            return Err(format!("アーカイブ内の未対応エントリ: {name}"));
        }
        if out.iter().any(|e: &TarEntry| e.name == name) {
            return Err(format!("アーカイブ内に重複エントリ: {name}"));
        }
        out.push(TarEntry {
            name,
            size,
            data_offset: offset + 512,
        });
        offset = offset
            .checked_add(512 + size.div_ceil(512).saturating_mul(512))
            .ok_or("アーカイブのサイズが異常です")?;
        if out.len() > 32 {
            return Err("アーカイブのエントリ数が多すぎます".into());
        }
    }
    if out.is_empty() {
        return Err("アーカイブが空か壊れています".into());
    }
    Ok(out)
}

fn tar_extract_entry(
    archive: &Path,
    entry: &TarEntry,
    dest: &Path,
) -> Result<(), String> {
    use std::io::{Seek, SeekFrom};
    let mut f = std::fs::File::open(archive).map_err(|e| format!("アーカイブを開けません: {e}"))?;
    f.seek(SeekFrom::Start(entry.data_offset))
        .map_err(|e| format!("アーカイブ読み取り失敗: {e}"))?;
    let mut out = std::fs::File::create(dest)
        .map_err(|e| format!("{} 作成失敗: {e}", dest.display()))?;
    let mut remaining = entry.size;
    let mut buf = [0u8; 256 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = f
            .read(&mut buf[..want])
            .map_err(|e| format!("アーカイブ読み取り失敗: {e}"))?;
        if n == 0 {
            return Err("アーカイブが途中で切れています".into());
        }
        out.write_all(&buf[..n])
            .map_err(|e| format!("書き込み失敗: {e}"))?;
        remaining -= n as u64;
    }
    out.sync_all().ok();
    Ok(())
}

fn parse_manifest(text: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn read_manifest_head(path: &Path) -> Option<std::collections::HashMap<String, String>> {
    let entries = tar_list(path).ok()?;
    let manifest = entries.iter().find(|e| e.name == "manifest.txt")?;
    if manifest.size > 1024 * 1024 {
        return None;
    }
    use std::io::{Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    f.seek(SeekFrom::Start(manifest.data_offset)).ok()?;
    let mut data = vec![0u8; manifest.size as usize];
    f.read_exact(&mut data).ok()?;
    Some(parse_manifest(&String::from_utf8_lossy(&data)))
}

// ------------------------------------------------------------ create ----

fn unique_backup_name(prefix: &str) -> String {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    // Random suffix + existence check: after a reboot the
    // process-local sequence restarts, and same-second backups
    // must never reuse (and overwrite) an existing name.
    loop {
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let rand = ops::random_hex(3);
        let name = format!(
            "{prefix}-{}-{:04}{}.yadobak.tar",
            state::unix_now(),
            seq % 10000,
            if rand.is_empty() { String::new() } else { rand }
        );
        let dir = backups_dir();
        if !dir.join(&name).exists() && !dir.join(format!(".{name}.part")).exists() {
            return name;
        }
    }
}

/// Partial archive removed on drop unless disarmed after rename:
/// no error path leaks a multi-GB .part file (audit A-M4).
struct PartGuard(Option<PathBuf>);
impl PartGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for PartGuard {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn prune_retention(vm_id: u32) {
    let keep = settings::get().backup_keep as usize;
    if keep == 0 {
        return;
    }
    let mine: Vec<BackupInfo> = list_backups()
        .into_iter()
        .filter(|b| b.vm_id == vm_id)
        .collect();
    for old in mine.iter().skip(keep) {
        let _ = std::fs::remove_file(backups_dir().join(&old.name));
        state::log_line(format!("[backup] 保持数超過のため削除: {}", old.name));
    }
}

/// Live disk copy via QMP drive-backup job. Returns when the
/// job completes; the guest keeps running throughout.
fn live_backup_disk(id: u32, index: usize, dest: &Path) -> Result<(), String> {
    let job_id = format!("yado-backup-{id}-{index}");
    // The file blockdev node opens an existing file; drive-backup
    // then creates the qcow2 image inside it.
    std::fs::File::create(dest)
        .map_err(|e| format!("ライブバックアップ先作成失敗: {e}"))?;
    let add = format!(
        "{{\"execute\":\"blockdev-add\",\"arguments\":{{\"driver\":\"file\",\"node-name\":\"{job_id}-file\",\"filename\":{}}}}}",
        crate::json::quoted(&dest.to_string_lossy())
    );
    vm::qmp_timeout(id, &add, Duration::from_secs(30))?;
    // Full job teardown: cancel (if asked), wait for the job to
    // conclude/disappear, dismiss, then blockdev-del. Deleting
    // the node while the job still runs leaks/fails and leaves
    // the guest with a dangling backup job (audit A-M5).
    let cleanup = |id: u32, cancel: bool| {
        if cancel {
            let _ = vm::qmp_timeout(
                id,
                &format!(
                    "{{\"execute\":\"job-cancel\",\"arguments\":{{\"id\":\"{job_id}\"}}}}"
                ),
                Duration::from_secs(10),
            );
        }
        let wait_deadline = std::time::Instant::now() + Duration::from_secs(120);
        loop {
            let jobs = vm::qmp_timeout(
                id,
                "{\"execute\":\"query-jobs\"}",
                Duration::from_secs(10),
            );
            let mut present = false;
            let mut concluded = false;
            if let Ok(crate::json::Json::Arr(list)) = &jobs {
                for job in list {
                    if job.get("id").and_then(|v| v.as_str()) == Some(job_id.as_str()) {
                        present = true;
                        concluded = job.get("status").and_then(|v| v.as_str())
                            == Some("concluded");
                    }
                }
            }
            if !present {
                break;
            }
            if concluded {
                let _ = vm::qmp_timeout(
                    id,
                    &format!(
                        "{{\"execute\":\"job-dismiss\",\"arguments\":{{\"id\":\"{job_id}\"}}}}"
                    ),
                    Duration::from_secs(10),
                );
                break;
            }
            if std::time::Instant::now() > wait_deadline {
                state::log_line(format!(
                    "[backup] VM {id} ライブバックアップジョブ {job_id} の終了待ちがタイムアウトしました"
                ));
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        let _ = vm::qmp_timeout(
            id,
            &format!(
                "{{\"execute\":\"blockdev-del\",\"arguments\":{{\"node-name\":\"{job_id}-file\"}}}}"
            ),
            Duration::from_secs(10),
        );
    };
    let backup = format!(
        "{{\"execute\":\"drive-backup\",\"arguments\":{{\"device\":\"hd{index}\",\"target\":\"{job_id}-file\",\"sync\":\"full\",\"format\":\"qcow2\",\"job-id\":\"{job_id}\",\"compress\":true}}}}"
    );
    if let Err(e) = vm::qmp_timeout(id, &backup, Duration::from_secs(30)) {
        cleanup(id, false);
        return Err(format!("ライブバックアップ開始失敗: {e}"));
    }
    // Poll the job until it concludes.
    let deadline = std::time::Instant::now() + Duration::from_secs(6 * 3600);
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let jobs = match vm::qmp_timeout(
            id,
            "{\"execute\":\"query-jobs\"}",
            Duration::from_secs(10),
        ) {
            Ok(j) => j,
            Err(e) => {
                cleanup(id, true);
                return Err(format!("ライブバックアップ状態確認失敗: {e}"));
            }
        };
        let mut found = false;
        let mut status = String::new();
        let mut error = String::new();
        if let crate::json::Json::Arr(list) = &jobs {
            for job in list {
                if job.get("id").and_then(|v| v.as_str()) == Some(job_id.as_str()) {
                    found = true;
                    status = job
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    error = job
                        .get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                }
            }
        }
        if !found {
            break; // job finished and auto-dismissed
        }
        match status.as_str() {
            "concluded" => {
                let _ = vm::qmp_timeout(
                    id,
                    &format!(
                        "{{\"execute\":\"job-dismiss\",\"arguments\":{{\"id\":\"{job_id}\"}}}}"
                    ),
                    Duration::from_secs(10),
                );
                if !error.is_empty() {
                    cleanup(id, false);
                    return Err(format!("ライブバックアップ失敗: {error}"));
                }
                break;
            }
            "aborting" => {
                cleanup(id, false);
                return Err("ライブバックアップが中止されました".into());
            }
            _ => {}
        }
        if std::time::Instant::now() > deadline {
            cleanup(id, true);
            return Err("ライブバックアップがタイムアウトしました（6時間）".into());
        }
    }
    cleanup(id, false);
    Ok(())
}

/// Back up one VM. Serialized globally (one backup at a time).
pub fn backup_vm(id: u32, source: &str) -> Result<String, String> {
    let _guard = vm::claim_key("backup")?;
    let result = backup_vm_inner(id, source);
    if result.is_ok() {
        ops::after_backup_hook();
    }
    result
}

fn backup_vm_inner(id: u32, source: &str) -> Result<String, String> {
    // Per-VM transitional claim for the whole backup (audit
    // A-H2): start/edit/delete/grow/snapshot/stop cannot race the
    // convert/live-backup, and the manifest def below is the same
    // snapshot the disks are captured from.
    let _vm_guard = vm::claim_vm(id, "backup")?;
    let data_dir = vm::data_dir();
    let def = vm::get_vm(id).ok_or_else(|| format!("VM {id}がありません"))?;
    let _media_guards = vm::claim_def_media(&def)?;
    let running = vm::is_running(id);
    let consistency = if running {
        "live-crash-consistent"
    } else {
        "stopped"
    };
    // Capacity pre-check: estimate from actual disk bytes.
    let info = vm::host_info();
    let estimate: u64 = (0..def.disks.len())
        .map(|i| {
            std::fs::metadata(vm::disk_file_path(&data_dir, &def, i))
                .map(|m| m.len())
                .unwrap_or(0)
        })
        .sum();
    // Staging (converted disks) and the tar archive coexist, so
    // the real need is ~2x the source bytes plus a reserve
    // (audit A-M4: the old check undercounted by half).
    let needed = estimate
        .saturating_mul(2)
        .saturating_add(256 * 1024 * 1024);
    if info.data_free_bytes > 0 && needed > info.data_free_bytes {
        return Err(format!(
            "空き容量不足です（必要見込み {}＝変換作業＋アーカイブ、空き {}）",
            vm::fmt_bytes(needed),
            vm::fmt_bytes(info.data_free_bytes)
        ));
    }
    let dir = backups_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("backupsフォルダ作成失敗: {e}"))?;
    let staging = data_dir.join("tmp").join(format!(
        "backup-stage-{}-{}",
        std::process::id(),
        state::unix_now()
    ));
    std::fs::create_dir_all(&staging).map_err(|e| format!("作業フォルダ作成失敗: {e}"))?;
    let result = (|| -> Result<String, String> {
        // Stage converted disks.
        let mut staged: Vec<(String, PathBuf, String)> = Vec::new(); // (arcname, path, role)
        for (i, disk) in def.disks.iter().enumerate() {
            let arcname = format!("disk{i}.qcow2");
            let dest = staging.join(&arcname);
            if running && !disk.readonly && !vm::is_fmtowns(&def.arch) && !vm::is_retro(&def.arch) {
                live_backup_disk(id, i, &dest)?;
            } else {
                let src = vm::disk_file_path(&data_dir, &def, i);
                if !src.exists() {
                    return Err(format!("ディスク{}がありません: {}", i + 1, src.display()));
                }
                vm::qemu_img(&[
                    "convert".into(),
                    "-O".into(),
                    "qcow2".into(),
                    "-c".into(),
                    src.to_string_lossy().into_owned(),
                    dest.to_string_lossy().into_owned(),
                ])
                .map_err(|e| format!("ディスク{}の変換失敗: {e}", i + 1))?;
            }
            let role = if disk.is_attached() {
                format!(
                    "attached:{}:{}",
                    disk.source,
                    if disk.readonly { "readonly" } else { "rw" }
                )
            } else {
                "own".to_string()
            };
            staged.push((arcname, dest, role));
        }
        let nvram = vm::vm_dir(&data_dir, id).join("nvram.fd");
        let has_nvram = nvram.exists();
        // FM TOWNS ROM zip is the user's own copyrighted file;
        // include it so a restore is bootable, and treat the
        // archive as containing copyrighted material.
        let rom_src = if (vm::is_fmtowns(&def.arch) || vm::is_retro(&def.arch))
            && !def.towns_rom.is_empty()
        {
            vm::media_path(&data_dir, &def.towns_rom)
        } else { None };
        let has_rom = rom_src.is_some();
        // swtpm state = TPM identity (BitLocker etc.). Flat tar
        // name; restored only for same-ID restore, never clones.
        let tpm_dir = crate::secboot::tpm_state_dir(&vm::vm_dir(&data_dir, id));
        let tpm_src = ["tpm2-00.permall", "tpm-00.permall"]
            .iter()
            .map(|n| (n.to_string(), tpm_dir.join(n)))
            .find(|(_, p)| p.exists());
        // vm.conf fragment from the SAME def snapshot the disks
        // were captured from (not a re-read that could differ).
        let mut fragment_cfg = vm::config_snapshot();
        // Never carry host secrets into a VM backup: replication
        // ships this archive to a peer host. Keep only pool
        // definitions (no secrets) for placement context.
        let pools = fragment_cfg.host.pools.clone();
        fragment_cfg.host = crate::settings::Settings::default();
        fragment_cfg.host.pools = pools;
        fragment_cfg.vms = vec![def.clone()];
        fragment_cfg.templates.clear();
        let vm_conf = vm::render_config(&fragment_cfg);
        // Manifest with checksums.
        let created = state::unix_now();
        let mut manifest = String::new();
        manifest.push_str("format=yadoos-backup-1\n");
        manifest.push_str("kind=vm\n");
        manifest.push_str(&format!("vm_id={id}\n"));
        manifest.push_str(&format!("vm_name={}\n", def.name.replace('\n', " ")));
        manifest.push_str(&format!("created={created}\n"));
        manifest.push_str(&format!("yadoos_version={}\n", state::VERSION));
        manifest.push_str(&format!("consistency={consistency}\n"));
        if running {
            manifest.push_str(
                "consistency_note=live per-disk crash-consistent; disks captured sequentially, NVRAM copied after disks (not atomic across disks/NVRAM)\n",
            );
        }
        manifest.push_str(&format!("source={source}\n"));
        manifest.push_str(&format!("disks={}\n", def.disks.len()));
        manifest.push_str(&format!("nvram={}\n", if has_nvram { 1 } else { 0 }));
        manifest.push_str(&format!("towns_rom={}\n", if has_rom { 1 } else { 0 }));
        manifest.push_str(&format!("tpm={}\n", if tpm_src.is_some() { 1 } else { 0 }));
        let mut file_lines = String::new();
        for (arcname, path, role) in &staged {
            let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            let sha = ops::sha256_file(path)?;
            file_lines.push_str(&format!("file={arcname}|{size}|{sha}|{role}\n"));
        }
        if has_nvram {
            let size = std::fs::metadata(&nvram).map(|m| m.len()).unwrap_or(0);
            let sha = ops::sha256_file(&nvram)?;
            file_lines.push_str(&format!("file=nvram.fd|{size}|{sha}|nvram\n"));
        }
        if let Some(rom) = &rom_src {
            let size = std::fs::metadata(rom).map(|m| m.len()).unwrap_or(0);
            let sha = ops::sha256_file(rom)?;
            file_lines.push_str(&format!("file=towns-rom.zip|{size}|{sha}|rom\n"));
        }
        if let Some((tpm_name, tpm_path)) = &tpm_src {
            let size = std::fs::metadata(tpm_path).map(|m| m.len()).unwrap_or(0);
            let sha = ops::sha256_file(tpm_path)?;
            file_lines.push_str(&format!("file={tpm_name}|{size}|{sha}|tpm\n"));
        }
        let vm_conf_sha = ops::sha256_hex(vm_conf.as_bytes());
        file_lines.push_str(&format!(
            "file=vm.conf|{}|{vm_conf_sha}|config\n",
            vm_conf.len()
        ));
        manifest.push_str(&file_lines);
        // Recheck with actual staged bytes before writing the tar
        // (staging + archive coexist until the rename).
        let staged_bytes: u64 = staged
            .iter()
            .map(|(_, p, _)| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
            .sum();
        let free_now = vm::data_free_bytes();
        if free_now > 0 && staged_bytes + 256 * 1024 * 1024 > free_now {
            return Err(format!(
                "空き容量不足です（アーカイブに必要 {}、空き {}）",
                vm::fmt_bytes(staged_bytes),
                vm::fmt_bytes(free_now)
            ));
        }
        // Write archive to tmp name, then rename into place.
        let name = unique_backup_name(&format!("vm{id}"));
        let tmp_archive = dir.join(format!(".{name}.part"));
        let mut part_guard = PartGuard(Some(tmp_archive.clone()));
        {
            let file = std::fs::File::create(&tmp_archive)
                .map_err(|e| format!("アーカイブ作成失敗: {e}"))?;
            let mut w = std::io::BufWriter::new(file);
            tar_write_bytes(&mut w, "manifest.txt", manifest.as_bytes())?;
            tar_write_bytes(&mut w, "vm.conf", vm_conf.as_bytes())?;
            for (arcname, path, _) in &staged {
                tar_write_file(&mut w, arcname, path)?;
            }
            if has_nvram {
                tar_write_file(&mut w, "nvram.fd", &nvram)?;
            }
            if let Some(rom) = &rom_src {
                tar_write_file(&mut w, "towns-rom.zip", rom)?;
            }
            if let Some((tpm_name, tpm_path)) = &tpm_src {
                tar_write_file(&mut w, tpm_name, tpm_path)?;
            }
            w.write_all(&[0u8; 1024])
                .map_err(|e| format!("アーカイブ書き込み失敗: {e}"))?;
            w.flush().map_err(|e| format!("アーカイブ書き込み失敗: {e}"))?;
            w.get_ref().sync_all().ok();
        }
        std::fs::rename(&tmp_archive, dir.join(&name))
            .map_err(|e| format!("アーカイブ配置失敗: {e}"))?;
        part_guard.disarm();
        crate::sys::sync_disks();
        let bytes = std::fs::metadata(dir.join(&name))
            .map(|m| m.len())
            .unwrap_or(0);
        state::log_line(format!(
            "[backup] VM {id} ({}) -> {name} ({}, {consistency}, source={source})",
            def.name,
            vm::fmt_bytes(bytes)
        ));
        Ok(format!(
            "VM {id}「{}」をバックアップしました: {name}（{}、{}）",
            def.name,
            vm::fmt_bytes(bytes),
            if running {
                "稼働中ライブ・クラッシュ整合"
            } else {
                "停止中・完全整合"
            }
        ))
    })();
    let _ = std::fs::remove_dir_all(&staging);
    if result.is_ok() {
        prune_retention(id);
    }
    result
}

/// Config-only backup archive.
pub fn backup_config(source: &str) -> Result<String, String> {
    let _guard = vm::claim_key("backup")?;
    let result = backup_config_inner(source);
    if result.is_ok() {
        ops::after_backup_hook();
    }
    result
}

fn backup_config_inner(source: &str) -> Result<String, String> {
    let dir = backups_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("backupsフォルダ作成失敗: {e}"))?;
    let conf = vm::export_config();
    let created = state::unix_now();
    let manifest = format!(
        "format=yadoos-backup-1\nkind=config\nvm_id=0\nvm_name=\ncreated={created}\nyadoos_version={}\nconsistency=stopped\nsource={source}\ndisks=0\nnvram=0\nfile=yadoos.conf|{}|{}|config\n",
        state::VERSION,
        conf.len(),
        ops::sha256_hex(conf.as_bytes())
    );
    let name = unique_backup_name("config");
    let tmp_archive = dir.join(format!(".{name}.part"));
    let mut part_guard = PartGuard(Some(tmp_archive.clone()));
    {
        let file =
            std::fs::File::create(&tmp_archive).map_err(|e| format!("アーカイブ作成失敗: {e}"))?;
        let mut w = std::io::BufWriter::new(file);
        tar_write_bytes(&mut w, "manifest.txt", manifest.as_bytes())?;
        tar_write_bytes(&mut w, "yadoos.conf", conf.as_bytes())?;
        w.write_all(&[0u8; 1024])
            .map_err(|e| format!("アーカイブ書き込み失敗: {e}"))?;
        w.flush().map_err(|e| format!("アーカイブ書き込み失敗: {e}"))?;
        w.get_ref().sync_all().ok();
    }
    std::fs::rename(&tmp_archive, dir.join(&name))
        .map_err(|e| format!("アーカイブ配置失敗: {e}"))?;
    part_guard.disarm();
    crate::sys::sync_disks();
    state::log_line(format!("[backup] config -> {name} (source={source})"));
    // Config backups are pruned too (audit A-M4: they never were).
    prune_retention(0);
    Ok(format!("設定をバックアップしました: {name}"))
}

/// Back up every VM plus the config, sequentially.
pub fn backup_all(source: &str) -> Result<String, String> {
    let _guard = vm::claim_key("backup")?;
    let cfg = vm::config_snapshot();
    let mut done = Vec::new();
    let mut failed = Vec::new();
    for def in &cfg.vms {
        match backup_vm_inner(def.id, source) {
            Ok(_) => {
                prune_retention(def.id);
                done.push(def.id.to_string());
            }
            Err(e) => failed.push(format!("VM {}: {e}", def.id)),
        }
    }
    match backup_config_inner(source) {
        Ok(_) => done.push("設定".into()),
        Err(e) => failed.push(format!("設定: {e}")),
    }
    if failed.is_empty() {
        ops::after_backup_hook();
        Ok(format!(
            "全VMバックアップ完了（{}）",
            if done.is_empty() {
                "対象なし".into()
            } else {
                done.join(", ")
            }
        ))
    } else {
        Err(format!(
            "一部失敗しました。完了: {} / 失敗: {}",
            done.join(", "),
            failed.join(" / ")
        ))
    }
}

pub fn delete_backup(name: &str) -> Result<String, String> {
    if !valid_backup_name(name) {
        return Err("バックアップ名が不正です".into());
    }
    let _guard = vm::claim_key("backup")?;
    std::fs::remove_file(backups_dir().join(name))
        .map_err(|e| format!("バックアップ削除失敗: {e}"))?;
    crate::sys::sync_disks();
    Ok(format!("バックアップ {name} を削除しました"))
}

pub fn backup_path(name: &str) -> Option<PathBuf> {
    if !valid_backup_name(name) {
        return None;
    }
    let path = backups_dir().join(name);
    if path.exists() {
        Some(path)
    } else {
        None
    }
}

// ----------------------------------------------------------- restore ----

struct VerifiedArchive {
    manifest: std::collections::HashMap<String, String>,
    staging: PathBuf,
}

/// Extract + checksum-verify an archive into a staging dir.
fn verify_and_stage(name: &str) -> Result<VerifiedArchive, String> {
    let path = backup_path(name).ok_or_else(|| format!("バックアップ {name} がありません"))?;
    let entries = tar_list(&path)?;
    let manifest_entry = entries
        .iter()
        .find(|e| e.name == "manifest.txt")
        .ok_or("manifest.txt がありません（YadoOSバックアップではありません）")?;
    if manifest_entry.size > 1024 * 1024 {
        return Err("manifestが大きすぎます".into());
    }
    // Capacity check BEFORE extracting (audit A-M6): staging
    // extraction plus the installed disk copies coexist, so
    // budget ~2x the archive payload plus a reserve.
    let payload: u64 = entries.iter().map(|e| e.size).sum();
    let free = vm::data_free_bytes();
    let needed = payload
        .saturating_mul(2)
        .saturating_add(256 * 1024 * 1024);
    if free > 0 && needed > free {
        return Err(format!(
            "空き容量不足です（復元に必要見込み {}、空き {}）。不要なイメージやバックアップを削除してください",
            vm::fmt_bytes(needed),
            vm::fmt_bytes(free)
        ));
    }
    let data_dir = vm::data_dir();
    let staging = data_dir.join("tmp").join(format!(
        "restore-stage-{}-{}",
        std::process::id(),
        state::unix_now()
    ));
    std::fs::create_dir_all(&staging).map_err(|e| format!("作業フォルダ作成失敗: {e}"))?;
    let result = (|| -> Result<std::collections::HashMap<String, String>, String> {
        for entry in &entries {
            // Only known flat names; anything else is refused.
            let known = entry.name == "manifest.txt"
                || entry.name == "vm.conf"
                || entry.name == "yadoos.conf"
                || entry.name == "nvram.fd"
                || entry.name == "towns-rom.zip"
                || entry.name == "tpm2-00.permall"
                || entry.name == "tpm-00.permall"
                || (entry.name.starts_with("disk") && entry.name.ends_with(".qcow2"));
            if !known || entry.name.contains('/') {
                return Err(format!("アーカイブ内の不明なエントリ: {}", entry.name));
            }
            tar_extract_entry(&path, entry, &staging.join(&entry.name))?;
        }
        let manifest_text = std::fs::read_to_string(staging.join("manifest.txt"))
            .map_err(|e| format!("manifest読み取り失敗: {e}"))?;
        let manifest = parse_manifest(&manifest_text);
        if manifest.get("format").map(|v| v.as_str()) != Some("yadoos-backup-1") {
            return Err("対応していないバックアップ形式です".into());
        }
        // Verify every file= line: size + SHA-256.
        let mut listed: Vec<String> = Vec::new();
        for line in manifest_text.lines() {
            let Some(rest) = line.strip_prefix("file=") else {
                continue;
            };
            let f: Vec<&str> = rest.split('|').collect();
            if f.len() < 3 {
                return Err(format!("manifestのfile行が不正です: {line}"));
            }
            let (fname, size, sha) = (f[0], f[1], f[2]);
            if fname.contains('/') || fname.contains("..") {
                return Err(format!("manifest内の不正なパス: {fname}"));
            }
            let fpath = staging.join(fname);
            let actual_size = std::fs::metadata(&fpath)
                .map_err(|_| format!("アーカイブに {fname} がありません"))?
                .len();
            if actual_size.to_string() != size {
                return Err(format!(
                    "{fname} のサイズがmanifestと一致しません（破損しています）"
                ));
            }
            let actual_sha = ops::sha256_file(&fpath)?;
            if actual_sha != sha {
                return Err(format!(
                    "{fname} のSHA-256が一致しません（破損しています）"
                ));
            }
            listed.push(fname.to_string());
        }
        for entry in &entries {
            if entry.name != "manifest.txt" && !listed.contains(&entry.name) {
                return Err(format!(
                    "manifestに無いエントリがあります: {}",
                    entry.name
                ));
            }
        }
        Ok(manifest)
    })();
    match result {
        Ok(manifest) => Ok(VerifiedArchive { manifest, staging }),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staging);
            Err(e)
        }
    }
}

/// Cross-check manifest vs vm.conf vs archive filename vs staged
/// files (audit A-H3: an archive listed as VM101 could overwrite
/// VM102 because nothing tied the three together).
fn cross_check_manifest(
    manifest: &std::collections::HashMap<String, String>,
    def: &VmDef,
    archive_name: &str,
    staged_disks: usize,
    staged_nvram: bool,
    staged_tpm: bool,
    file_lines: &[String],
) -> Result<(), String> {
    let manifest_id: u32 = manifest
        .get("vm_id")
        .and_then(|v| v.parse().ok())
        .ok_or("manifestにvm_idがありません")?;
    if manifest_id != def.id {
        return Err(format!(
            "manifestのVM ID（{manifest_id}）とvm.confのVM ID（{}）が一致しません。復元を中止しました",
            def.id
        ));
    }
    if let Some(rest) = archive_name.strip_prefix("vm") {
        if let Some((id_text, _)) = rest.split_once('-') {
            if let Ok(file_id) = id_text.parse::<u32>() {
                if file_id != def.id {
                    return Err(format!(
                        "ファイル名のVM ID（{file_id}）と中身のVM ID（{}）が一致しません。復元を中止しました",
                        def.id
                    ));
                }
            }
        }
    }
    let manifest_disks: usize = manifest
        .get("disks")
        .and_then(|v| v.parse().ok())
        .ok_or("manifestにdisksがありません")?;
    if manifest_disks != def.disks.len() || manifest_disks != staged_disks {
        return Err(format!(
            "ディスク数が一致しません（manifest {manifest_disks} / vm.conf {} / アーカイブ内 {staged_disks}）。復元を中止しました",
            def.disks.len()
        ));
    }
    let manifest_nvram = manifest.get("nvram").map(|v| v == "1").unwrap_or(false);
    if manifest_nvram != staged_nvram {
        return Err(
            "NVRAMの有無がmanifestと一致しません。復元を中止しました".into(),
        );
    }
    let manifest_tpm = manifest.get("tpm").map(|v| v == "1").unwrap_or(false);
    if manifest_tpm != staged_tpm {
        return Err(
            "TPM状態の有無がmanifestと一致しません。復元を中止しました".into(),
        );
    }
    for i in 0..def.disks.len() {
        let want = format!("disk{i}.qcow2");
        if !file_lines.iter().any(|f| f == &want) {
            return Err(format!(
                "manifestに {want} がありません。復元を中止しました"
            ));
        }
    }
    if !file_lines.iter().any(|f| f == "vm.conf") {
        return Err("manifestにvm.confがありません。復元を中止しました".into());
    }
    Ok(())
}

/// Restore a VM backup. `target_id` None = original ID (overwrite
/// requires the VM stopped; caller confirms). Some(new) =
/// clone-restore under a fresh ID.
pub fn restore_backup(name: &str, target_id: Option<u32>) -> Result<String, String> {
    let _guard = vm::claim_key("backup")?;
    let verified = verify_and_stage(name)?;
    let result = restore_verified(name, &verified, target_id);
    let _ = std::fs::remove_dir_all(&verified.staging);
    result
}

fn restore_verified(
    name: &str,
    verified: &VerifiedArchive,
    target_id: Option<u32>,
) -> Result<String, String> {
    let manifest = &verified.manifest;
    let kind = manifest.get("kind").cloned().unwrap_or_default();
    if kind == "config" {
        let text = std::fs::read_to_string(verified.staging.join("yadoos.conf"))
            .map_err(|e| format!("yadoos.conf読み取り失敗: {e}"))?;
        vm::set_config_source("restore");
        let result = vm::import_config_except(&text, Some("backup"));
        vm::set_config_source("");
        return result.map(|msg| format!("設定バックアップ {name} を復元しました: {msg}"));
    }
    if kind != "vm" {
        return Err(format!("不明なバックアップ種別です: {kind}"));
    }
    let vm_conf = std::fs::read_to_string(verified.staging.join("vm.conf"))
        .map_err(|e| format!("vm.conf読み取り失敗: {e}"))?;
    let report = vm::parse_config_report(&vm_conf);
    if !report.errors.is_empty() {
        return Err(format!(
            "バックアップ内のVM定義が壊れています: {}",
            report.errors.join(" / ")
        ));
    }
    let mut def: VmDef = report
        .config
        .vms
        .into_iter()
        .next()
        .ok_or("バックアップ内にVM定義がありません")?;
    let original_id = def.id;
    // Cross-check manifest / filename / staged files against
    // vm.conf BEFORE anything destructive (audit A-H3).
    let staged_disks = (0..16)
        .take_while(|i| verified.staging.join(format!("disk{i}.qcow2")).exists())
        .count();
    let staged_nvram = verified.staging.join("nvram.fd").exists();
    let staged_tpm_name = ["tpm2-00.permall", "tpm-00.permall"]
        .iter()
        .find(|n| verified.staging.join(n).exists())
        .map(|n| n.to_string());
    let file_lines: Vec<String> = std::fs::read_to_string(verified.staging.join("manifest.txt"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.strip_prefix("file="))
        .filter_map(|rest| rest.split('|').next().map(|s| s.to_string()))
        .collect();
    cross_check_manifest(
        manifest,
        &def,
        name,
        staged_disks,
        staged_nvram,
        staged_tpm_name.is_some(),
        &file_lines,
    )?;
    // Validate every staged disk (rejects backing-file images and
    // corruption) and adopt the actual virtual sizes.
    for i in 0..def.disks.len() {
        let staged = verified.staging.join(format!("disk{i}.qcow2"));
        let (_fmt, virtual_bytes) =
            vm::validate_uploaded_image(&staged, &format!("disk{i}.qcow2"))
                .map_err(|e| format!("バックアップのディスク{}が不正です: {e}", i + 1))?;
        def.disks[i].size_gib = vm::virtual_gib_ceil(virtual_bytes)?;
    }
    let target = target_id.unwrap_or(original_id);
    if !(100..=999).contains(&target) {
        return Err("VM IDは100〜999にしてください".into());
    }
    let clone_restore = target != original_id;
    def.id = target;
    if clone_restore {
        // Avoid MAC / port-forward collisions with the original.
        for nic in &mut def.nics {
            nic.mac.clear();
            nic.forwards.clear();
        }
        def.forwards.clear();
        def.name = format!("{} (復元)", def.name);
        if def.name.chars().count() > 48 {
            def.name = def.name.chars().take(48).collect();
        }
    }
    // Restored disks are always the VM's own qcow2.
    for disk in &mut def.disks {
        disk.source.clear();
        disk.format.clear();
        disk.readonly = false;
        disk.copy_source = false;
    }
    def.normalize();
    let data_dir = vm::data_dir();
    let exists = vm::get_vm(target).is_some();
    if exists && vm::is_running(target) {
        return Err(format!(
            "VM {target} が稼働中のため復元できません（停止してください）"
        ));
    }
    // Capacity for the installed copies (staging already counted
    // in verify_and_stage).
    let info = vm::host_info();
    let needed: u64 = (0..def.disks.len())
        .map(|i| {
            std::fs::metadata(verified.staging.join(format!("disk{i}.qcow2")))
                .map(|m| m.len())
                .unwrap_or(0)
        })
        .sum();
    if info.data_free_bytes > 0 && needed > info.data_free_bytes {
        return Err(format!(
            "空き容量不足です（必要 {}、空き {}）",
            vm::fmt_bytes(needed),
            vm::fmt_bytes(info.data_free_bytes)
        ));
    }
    // Validate against live config (self when overwriting).
    {
        let cfg = vm::config_snapshot();
        vm::validate_vm(&def, &cfg, if exists { Some(target) } else { None })?;
    }
    let _vm_guard = vm::claim_vm(target, "restoring")?;
    // Re-check under the claim: the VM must not have started.
    if vm::is_running(target) {
        return Err(format!(
            "VM {target} が稼働中のため復元できません（停止してください）"
        ));
    }
    let old_pool = vm::get_vm(target).map(|v| v.pool).unwrap_or_default();
    let dir = vm::vm_dir(&data_dir, target);
    std::fs::create_dir_all(&dir).map_err(|e| format!("VMフォルダ作成失敗: {e}"))?;
    // Stage installed copies beside the targets first.
    let mut tmps: Vec<PathBuf> = Vec::new();
    let stage_result = (|| -> Result<(), String> {
        for i in 0..def.disks.len() {
            let staged = verified.staging.join(format!("disk{i}.qcow2"));
            let tmp = dir.join(format!(".restore-disk{i}.tmp"));
            if vm::raw_own_disk(&def.arch) {
                vm::qemu_img(&[
                    "convert".into(), "-O".into(), "raw".into(),
                    staged.to_string_lossy().into_owned(),
                    tmp.to_string_lossy().into_owned(),
                ]).map_err(|e| format!("ディスク変換失敗: {e}"))?;
            } else {
                std::fs::copy(&staged, &tmp).map_err(|e| format!("ディスク配置失敗: {e}"))?;
            }
            if let Ok(f) = std::fs::File::open(&tmp) {
                let _ = f.sync_all();
            }
            tmps.push(tmp);
        }
        if staged_nvram && !clone_restore {
            let tmp = dir.join(".restore-nvram.tmp");
            std::fs::copy(verified.staging.join("nvram.fd"), &tmp)
                .map_err(|e| format!("NVRAM配置失敗: {e}"))?;
            tmps.push(tmp);
        }
        if let Some(tpm_name) = &staged_tpm_name {
            if !clone_restore {
                let tmp = dir.join(".restore-tpm.tmp");
                std::fs::copy(verified.staging.join(tpm_name), &tmp)
                    .map_err(|e| format!("TPM状態配置失敗: {e}"))?;
                tmps.push(tmp);
            }
        }
        Ok(())
    })();
    if let Err(e) = stage_result {
        for tmp in &tmps {
            let _ = std::fs::remove_file(tmp);
        }
        return Err(e);
    }
    // Swap with old disks kept aside until the config save
    // succeeds; any failure rolls the old VM back intact.
    let mut swapped: Vec<(PathBuf, Option<PathBuf>)> = Vec::new(); // (dest, old)
    let swap = |dest: &Path, tmp: &Path, tag: &str,
                swapped: &mut Vec<(PathBuf, Option<PathBuf>)>|
     -> Result<(), String> {
        let old = if dest.exists() {
            let old = dir.join(format!(".restore-old-{tag}"));
            let _ = std::fs::remove_file(&old);
            std::fs::rename(dest, &old).map_err(|e| format!("旧ファイル退避失敗: {e}"))?;
            Some(old)
        } else {
            None
        };
        std::fs::rename(tmp, dest).map_err(|e| format!("ディスク配置失敗: {e}"))?;
        swapped.push((dest.to_path_buf(), old));
        Ok(())
    };
    let mut swap_result: Result<(), String> = Ok(());
    for i in 0..def.disks.len() {
        let dest = vm::disk_path_for_arch(&data_dir, target, i, &def.arch);
        let tmp = dir.join(format!(".restore-disk{i}.tmp"));
        if let Err(e) = swap(&dest, &tmp, &format!("disk{i}"), &mut swapped) {
            swap_result = Err(e);
            break;
        }
    }
    if swap_result.is_ok() {
        // Stale own disks beyond the restored count: move aside,
        // delete only after config save succeeds.
        for i in def.disks.len()..8 {
          for dest in [
            vm::disk_path_for_arch(&data_dir, target, i, &def.arch),
            vm::disk_path_for_arch(&data_dir, target, i, "x86_64"),
            vm::disk_path_for_arch(&data_dir, target, i, "fmtowns"),
          ] {
            if dest.exists() {
                let old = dir.join(format!(".restore-old-disk{i}"));
                let _ = std::fs::remove_file(&old);
                if std::fs::rename(&dest, &old).is_ok() {
                    swapped.push((dest, Some(old)));
                }
            }
          }
        }
        if clone_restore {
            // Clone = new machine identity: never inherit NVRAM
            // (Secure Boot keys/boot entries) or TPM state.
            for dest in [dir.join("nvram.fd"), dir.join("nvram.code")] {
                if dest.exists() {
                    let old = dir.join(format!(
                        ".restore-old-{}",
                        dest.file_name().unwrap().to_string_lossy()
                    ));
                    let _ = std::fs::remove_file(&old);
                    if std::fs::rename(&dest, &old).is_ok() {
                        swapped.push((dest, Some(old)));
                    }
                }
            }
            let tpm_dest = crate::secboot::tpm_state_dir(&dir);
            if tpm_dest.exists() {
                let old = dir.join(".restore-old-tpm");
                let _ = std::fs::remove_dir_all(&old);
                if std::fs::rename(&tpm_dest, &old).is_ok() {
                    swapped.push((tpm_dest, Some(old)));
                }
            }
        } else {
            if staged_nvram {
                let dest = dir.join("nvram.fd");
                let tmp = dir.join(".restore-nvram.tmp");
                swap_result = swap(&dest, &tmp, "nvram", &mut swapped);
                if swap_result.is_ok() {
                    let code = if def.secure_boot {
                        crate::secboot::find_secure_code(&def.arch)
                    } else {
                        vm::ovmf_code()
                    };
                    if let Some(code) = code {
                        let _ = std::fs::write(
                            dir.join("nvram.code"),
                            code.to_string_lossy().as_bytes(),
                        );
                    }
                }
            }
            if swap_result.is_ok() {
                if let Some(tpm_name) = &staged_tpm_name {
                    let tpm_dest_dir = crate::secboot::tpm_state_dir(&dir);
                    let _ = std::fs::create_dir_all(&tpm_dest_dir);
                    let dest = tpm_dest_dir.join(tpm_name);
                    let tmp = dir.join(".restore-tpm.tmp");
                    swap_result = swap(&dest, &tmp, "tpm", &mut swapped);
                }
            }
        }
    }
    let save = swap_result.and_then(|_| {
        vm::set_config_source("restore");
        let result = vm::save_config_mutated(|cfg| {
            if let Some(slot) = cfg.vms.iter_mut().find(|v| v.id == target) {
                *slot = def.clone();
            } else {
                cfg.vms.push(def.clone());
            }
            Ok(())
        });
        vm::set_config_source("");
        result.map(|_| ())
    });
    if let Err(e) = save {
        // Roll back: remove new files, restore old ones.
        for (dest, old) in swapped.iter().rev() {
            let _ = std::fs::remove_file(dest);
            let _ = std::fs::remove_dir_all(dest);
            if let Some(old) = old {
                let _ = std::fs::rename(old, dest);
            }
        }
        for tmp in &tmps {
            let _ = std::fs::remove_file(tmp);
        }
        crate::sys::sync_disks();
        return Err(format!(
            "復元に失敗したため元のVMをそのまま残しました: {e}"
        ));
    }
    // Storage pool (v0.13.0): restored disks land in the VM
    // folder first; drop the previous pool copies, then move
    // the restored disks into the def's pool (symlinks back).
    if !old_pool.is_empty() && old_pool != "default" {
        crate::pool::remove_vm_pool_files(&data_dir, target, &old_pool);
    }
    if def.pool != "default" {
        if let Err(e) = vm::apply_pool_placement(&data_dir, &def) {
            return Err(format!(
                "復元は完了しましたがプール配置に失敗しました: {e}（VM起動時に再試行します）"
            ));
        }
    }
    // FM TOWNS ROM zip back into the media library.
    let rom_staged = verified.staging.join("towns-rom.zip");
    if rom_staged.exists() && !def.towns_rom.is_empty() {
        let roms_dir = data_dir.join("roms");
        let _ = std::fs::create_dir_all(&roms_dir);
        let dest = roms_dir.join(&def.towns_rom);
        if !dest.exists() {
            let _ = std::fs::copy(&rom_staged, &dest);
        }
    }
    // Success: old disks can go now.
    for (_, old) in &swapped {
        if let Some(old) = old {
            let _ = std::fs::remove_file(old);
            let _ = std::fs::remove_dir_all(old);
        }
    }
    crate::sys::sync_disks();
    state::log_line(format!(
        "[backup] restored {name} -> VM {target} ({})",
        def.name
    ));
    Ok(format!(
        "バックアップ {name} をVM {target}「{}」に復元しました{}",
        def.name,
        if clone_restore {
            "（クローン復元）"
        } else if exists {
            "（上書き）"
        } else {
            ""
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_name_validation() {
        assert!(valid_backup_name("vm101-1797431760-0000.yadobak.tar"));
        assert!(!valid_backup_name("../evil.yadobak.tar"));
        assert!(!valid_backup_name("vm101.tar"));
    }

    #[test]
    fn tar_roundtrip() {
        let dir = std::env::temp_dir().join(format!("yado-tar-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let archive = dir.join("a.tar");
        {
            let file = std::fs::File::create(&archive).unwrap();
            let mut w = std::io::BufWriter::new(file);
            tar_write_bytes(&mut w, "manifest.txt", b"format=yadoos-backup-1\n").unwrap();
            tar_write_bytes(&mut w, "disk0.qcow2", &[7u8; 5000]).unwrap();
            w.write_all(&[0u8; 1024]).unwrap();
            w.flush().unwrap();
        }
        let entries = tar_list(&archive).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].size, 5000);
        let dest = dir.join("out.bin");
        tar_extract_entry(&archive, &entries[1], &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), vec![7u8; 5000]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tar_base256_overflow_rejected() {
        // Valid base-256 size round-trips through the header.
        let h = tar_header("disk0.qcow2", 16 * 1024 * 1024 * 1024);
        let (_, size, _) = tar_parse_header(&h).unwrap().unwrap();
        assert_eq!(size, 16 * 1024 * 1024 * 1024);
        // Overflow beyond u64 and negative encodings are refused.
        let mut bad = h;
        bad[125] = 1;
        assert!(tar_parse_header(&bad).is_err());
        let mut neg = h;
        neg[124] = 0xff;
        assert!(tar_parse_header(&neg).is_err());
    }

    #[test]
    fn manifest_cross_check() {
        let mut def = vm::new_default(101, "test");
        def.normalize();
        let mut manifest = std::collections::HashMap::new();
        manifest.insert("vm_id".into(), "101".into());
        manifest.insert("disks".into(), "1".into());
        manifest.insert("nvram".into(), "0".into());
        let files = vec!["vm.conf".to_string(), "disk0.qcow2".to_string()];
        assert!(cross_check_manifest(
            &manifest,
            &def,
            "vm101-123-0000.yadobak.tar",
            1,
            false,
            false,
            &files
        )
        .is_ok());
        // Archive listed as VM102 but containing VM101: refused.
        assert!(cross_check_manifest(
            &manifest,
            &def,
            "vm102-123-0000.yadobak.tar",
            1,
            false,
            false,
            &files
        )
        .is_err());
        // Manifest/vm.conf id mismatch: refused.
        let mut bad = manifest.clone();
        bad.insert("vm_id".into(), "102".into());
        assert!(cross_check_manifest(
            &bad,
            &def,
            "vm101-123-0000.yadobak.tar",
            1,
            false,
            false,
            &files
        )
        .is_err());
        // Disk count / nvram mismatches: refused.
        assert!(cross_check_manifest(
            &manifest,
            &def,
            "vm101-123-0000.yadobak.tar",
            2,
            false,
            false,
            &files
        )
        .is_err());
        assert!(cross_check_manifest(
            &manifest,
            &def,
            "vm101-123-0000.yadobak.tar",
            1,
            true,
            false,
            &files
        )
        .is_err());
    }
}
