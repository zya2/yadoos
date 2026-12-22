//! Storage pools (v0.13.0): btrfs-backed extra storage for VM disks.
//!
//! The default pool is `/data` itself and needs no definition.
//! Additional pools are whole-disk btrfs filesystems labelled
//! `YADOPOOL-<id>`, mounted at `<data>/pools/<id>`. A VM assigned
//! to a non-default pool keeps the real disk image under
//! `<pool>/vms/<vm-id>/` and a symlink at the historic
//! `<data>/vms/<vm-id>/<disk>` path, so existing QEMU paths,
//! backup code and config layout keep working unchanged.
//!
//! This module is deliberately self-contained (std + direct libc
//! FFI only, no `crate::` references): the safety checks re-read
//! `/sys/class/block`, `/proc/mounts` and `/proc/swaps` themselves
//! instead of reusing installer.rs, whose `DiskInfo.blocked`
//! carries the installer's 8 GiB minimum. That also keeps the
//! module compilable and testable standalone:
//! `rustc --edition 2021 --test src/pool.rs`.
//!
//! Destructive operations (`create_pool`, `add_device`) require
//! the exact confirmation string `FORMAT <pool-id>` and refuse
//! boot disks, mounted/swap/holder disks, disks under 256 MiB,
//! and any disk carrying a YADOESP/YADODATA/YADOOS or existing
//! YADOPOOL-* label. Nothing here ever mounts a pool degraded or
//! writes under an unmounted pool mountpoint: if the pool is not
//! mounted, VM-link setup fails instead of silently landing VM
//! disks on the underlying `/data` filesystem.
//!
//! Integration notes for the parent (not done here): register
//! `mod pool;` in main.rs, bundle btrfs-progs in build.py
//! (mkfs.btrfs + btrfs), seed the `btrfs` kernel module (its
//! dependency closure pulls raid6_pq/xor/libcrc32c etc.) and load
//! it before calling `ensure_mounted`, and persist `render_pools`
//! output as the config's `pools=` line.

use std::ffi::CString;
use std::io::Read as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::io::AsRawFd as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const DEFAULT_POOL_ID: &str = "default";
/// Smallest disk a pool may be created on / extended with.
pub const MIN_POOL_DISK_BYTES: u64 = 256 * 1024 * 1024;

const ESP_LABEL: &str = "YADOESP";
const DATA_LABEL: &str = "YADODATA";
const POOL_LABEL_PREFIX: &str = "YADOPOOL-";

// ---------------------------------------------------------------- defs ----

#[derive(Clone, Debug, PartialEq)]
pub struct PoolDef {
    pub id: String,
    pub name: String,
    /// "single" (no redundancy, capacity adds up) or
    /// "mirror" (btrfs raid1 data + metadata, 2+ disks).
    pub kind: String,
    /// Whole-disk names ("sdb", "nvme1n1", ...). Advisory after
    /// creation: the filesystem label is authoritative, disk
    /// names may change across boots.
    pub members: Vec<String>,
    pub created: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PoolStatus {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub members: Vec<String>,
    pub mounted: bool,
    pub total_bytes: u64,
    pub free_bytes: u64,
    /// Human-readable health, Japanese, suitable for direct UI
    /// display. Never claims "正常" when it could not check.
    pub health: String,
}

/// A whole disk as a pool-creation candidate. Mirrors
/// installer::DiskInfo's fields, but `blocked` is judged by pool
/// rules (256 MiB minimum) instead of installer rules (8 GiB).
#[derive(Clone, Debug, PartialEq)]
pub struct PoolDiskInfo {
    pub name: String,
    pub model: String,
    pub serial: String,
    pub size_bytes: u64,
    pub removable: bool,
    pub is_boot: bool,
    pub logical_block_size: u64,
    pub blocked: Option<String>,
}

impl PoolDiskInfo {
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

/// Pool ids: lowercase ASCII letters/digits and '-', 1..=24
/// chars, never "default" (that is the built-in /data pool).
pub fn valid_pool_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 24
        && id != DEFAULT_POOL_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn valid_pool_kind(kind: &str) -> bool {
    kind == "single" || kind == "mirror"
}

/// Whole-disk device name syntax ("sdb", "nvme1n1", "mmcblk1").
/// No slashes, no leading punctuation: this string is joined
/// onto /dev and /sys/class/block, so it must stay a plain name.
pub fn valid_disk_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .next()
            .map(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            .unwrap_or(false)
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && !name.contains("..")
}

pub fn pool_label(pool_id: &str) -> String {
    format!("{POOL_LABEL_PREFIX}{pool_id}")
}

/// Where a pool is (or would be) mounted. The default pool is
/// the data directory itself.
pub fn pool_mount(data_dir: &Path, pool_id: &str) -> PathBuf {
    if pool_id == DEFAULT_POOL_ID {
        data_dir.to_path_buf()
    } else {
        data_dir.join("pools").join(pool_id)
    }
}

// ------------------------------------------------------- config codec ----
//
// One config line: pools=<entry>;<entry>;...
// entry = id:kind:created:name:members
//   name    percent-encoded (any text round-trips: Japanese,
//           spaces, ';', ':', ',', '=', newlines, '%')
//   members comma-joined whole-disk names (syntax-checked)
// render_pools returns the value after "pools=" (like
// vm::render_bridges); parse_pools accepts the bare value or a
// full "pools=..." line.

fn pct_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn pct_decode(value: &str) -> Result<String, String> {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = value
                .get(i + 1..i + 3)
                .ok_or_else(|| format!("パーセントエンコードが不正です: {value}"))?;
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| format!("パーセントエンコードが不正です: {value}"))?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "プール名がUTF-8として不正です".to_string())
}

pub fn render_pools(pools: &[PoolDef]) -> String {
    pools
        .iter()
        .map(|p| {
            format!(
                "{}:{}:{}:{}:{}",
                p.id,
                p.kind,
                p.created,
                pct_encode(&p.name),
                p.members.join(",")
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}

pub fn parse_pools(text: &str) -> Result<Vec<PoolDef>, String> {
    let value = text.trim();
    let value = value.strip_prefix("pools=").unwrap_or(value).trim();
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let mut out: Vec<PoolDef> = Vec::new();
    for entry in value.split(';') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let fields: Vec<&str> = entry.split(':').collect();
        let [id, kind, created, name, members] = fields.as_slice() else {
            return Err(format!(
                "pools の書式が不正です: {entry}（例 pools=pool1:mirror:1700000000:%E5%90%8D%E5%89%8D:sdb,sdc）"
            ));
        };
        if !valid_pool_id(id) {
            return Err(format!("プールIDが不正です: {id}"));
        }
        if out.iter().any(|p: &PoolDef| p.id == *id) {
            return Err(format!("プールIDが重複しています: {id}"));
        }
        if !valid_pool_kind(kind) {
            return Err(format!("プール種別は single/mirror のみです: {kind}"));
        }
        let created: i64 = created
            .parse()
            .map_err(|_| format!("プール作成時刻が不正です: {created}"))?;
        let name = pct_decode(name)?;
        let mut member_list: Vec<String> = Vec::new();
        for member in members.split(',') {
            let member = member.trim();
            if !valid_disk_name(member) {
                return Err(format!("プールのメンバーディスク名が不正です: {member}"));
            }
            if member_list.iter().any(|m| m == member)
                || out.iter().any(|p| p.members.iter().any(|m| m == member))
            {
                return Err(format!(
                    "ディスク {member} が複数のプール（または同一プール内）で重複しています"
                ));
            }
            member_list.push(member.to_string());
        }
        if member_list.is_empty() {
            return Err(format!("プール {id} にメンバーがありません"));
        }
        // A mirror definition with one surviving member is
        // accepted here (degraded state must stay representable);
        // create_pool is where the 2-disk minimum is enforced.
        out.push(PoolDef {
            id: id.to_string(),
            name,
            kind: kind.to_string(),
            members: member_list,
            created,
        });
    }
    Ok(out)
}

fn validate_def(def: &PoolDef, require_members: bool) -> Result<(), String> {
    if !valid_pool_id(&def.id) {
        return Err(format!(
            "プールIDが不正です: {}（小文字英数と-、1〜24文字、default不可）",
            def.id
        ));
    }
    if !valid_pool_kind(&def.kind) {
        return Err(format!("プール種別は single/mirror のみです: {}", def.kind));
    }
    if require_members && def.members.is_empty() {
        return Err("プールのメンバーディスクが指定されていません".to_string());
    }
    let mut seen: Vec<&str> = Vec::new();
    for member in &def.members {
        if !valid_disk_name(member) {
            return Err(format!("ディスク名が不正です: {member}"));
        }
        if seen.contains(&member.as_str()) {
            return Err(format!("ディスク {member} が重複しています"));
        }
        seen.push(member);
    }
    if def.kind == "mirror" && require_members && def.members.len() < 2 {
        return Err("mirrorプールには2台以上のディスクが必要です".to_string());
    }
    Ok(())
}

fn check_confirm(def: &PoolDef, confirm: &str) -> Result<(), String> {
    let expected = format!("FORMAT {}", def.id);
    if confirm != expected {
        return Err(format!(
            "確認文字列が一致しません。対象ディスクの全データが消去されます。実行するには「{expected}」と正確に入力してください"
        ));
    }
    Ok(())
}

// ------------------------------------------------------------- mounts ----

#[derive(Clone, Debug)]
struct MountEntry {
    source: String,
    target: String,
    fstype: String,
}

/// /proc/mounts escapes space/tab/newline/backslash as octal
/// (\040 etc.) in the source and target fields.
fn unescape_mount_field(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let v = (bytes[i + 1] - b'0') as u32 * 64
                + (bytes[i + 2] - b'0') as u32 * 8
                + (bytes[i + 3] - b'0') as u32;
            out.push(v as u8);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_mounts(text: &str) -> Vec<MountEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3 {
            out.push(MountEntry {
                source: unescape_mount_field(fields[0]),
                target: unescape_mount_field(fields[1]),
                fstype: fields[2].to_string(),
            });
        }
    }
    out
}

fn read_mounts() -> Vec<MountEntry> {
    std::fs::read_to_string("/proc/mounts")
        .map(|t| parse_mounts(&t))
        .unwrap_or_default()
}

/// Lexically absolutize and resolve "." / ".." (no symlink
/// resolution; canonicalize is tried first by callers that care).
fn normalize_path(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::from("/");
    for component in absolute.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
            Component::Prefix(_) => {}
        }
    }
    out
}

fn canonical_or_normalize(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| normalize_path(path))
}

/// The mount stacked on exactly this path, if any (last entry
/// wins, matching kernel stacking).
fn mount_at(path: &Path) -> Option<MountEntry> {
    let want = canonical_or_normalize(path);
    read_mounts()
        .into_iter()
        .rev()
        .find(|m| normalize_path(Path::new(&m.target)) == want)
}

fn is_mounted_btrfs(path: &Path) -> bool {
    mount_at(path).map(|m| m.fstype == "btrfs").unwrap_or(false)
}

fn statvfs_bytes(path: &Path) -> (u64, u64) {
    #[repr(C)]
    struct Statvfs {
        f_bsize: u64,
        f_frsize: u64,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: u64,
        f_flag: u64,
        f_namemax: u64,
        f_spare: [i32; 6],
    }
    extern "C" {
        fn statvfs(path: *const u8, buf: *mut Statvfs) -> i32;
    }
    let cpath = match CString::new(path.as_os_str().as_bytes()) {
        Ok(p) => p,
        Err(_) => return (0, 0),
    };
    let mut buf = Statvfs {
        f_bsize: 0,
        f_frsize: 0,
        f_blocks: 0,
        f_bfree: 0,
        f_bavail: 0,
        f_files: 0,
        f_ffree: 0,
        f_favail: 0,
        f_fsid: 0,
        f_flag: 0,
        f_namemax: 0,
        f_spare: [0; 6],
    };
    let rc = unsafe { statvfs(cpath.as_ptr() as *const u8, &mut buf) };
    if rc != 0 {
        return (0, 0);
    }
    (
        buf.f_blocks.saturating_mul(buf.f_frsize),
        buf.f_bavail.saturating_mul(buf.f_frsize),
    )
}

fn sync_dir(dir: &Path) {
    if let Ok(f) = std::fs::File::open(dir) {
        let _ = f.sync_all();
    }
}

fn sync_all_disks() {
    extern "C" {
        fn sync();
    }
    unsafe { sync() }
}

// -------------------------------------------------------- tool runner ----

fn find_program(name: &str) -> Option<PathBuf> {
    let executable = |p: &Path| -> bool {
        std::fs::metadata(p)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    };
    if name.contains('/') {
        let p = PathBuf::from(name);
        return if executable(&p) { Some(p) } else { None };
    }
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).collect())
        .unwrap_or_default();
    for extra in [
        "/usr/sbin",
        "/sbin",
        "/usr/bin",
        "/bin",
        "/usr/local/sbin",
        "/usr/local/bin",
    ] {
        dirs.push(PathBuf::from(extra));
    }
    dirs.into_iter()
        .map(|d| d.join(name))
        .find(|p| executable(p))
}

struct ToolOutput {
    stdout: String,
    stderr: String,
}

fn tail_text(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        trimmed.to_string()
    } else {
        let skip = count - max_chars;
        format!("…{}", trimmed.chars().skip(skip).collect::<String>())
    }
}

/// Run a tool capturing both streams (reader threads, so a
/// chatty tool cannot deadlock on a full pipe), with a hard
/// timeout after which the child is killed.
fn run_program(program: &Path, args: &[String], timeout_secs: u64) -> Result<ToolOutput, String> {
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("{} を実行できません: {e}", program.display()))?;
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(pipe) = out_pipe.as_mut() {
            let _ = pipe.read_to_string(&mut s);
        }
        s
    });
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(pipe) = err_pipe.as_mut() {
            let _ = pipe.read_to_string(&mut s);
        }
        s
    });
    let pid = child.id() as i32;
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    // Exit code, tolerating the PID 1 reaper collecting the
    // child first (ECHILD): consult sys::reaped_status.
    let exit_code: i32 = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let stdout = out_thread.join().unwrap_or_default();
                    let stderr = err_thread.join().unwrap_or_default();
                    return Err(format!(
                        "{} が{}秒で終わらないため中止しました: {}",
                        program.display(),
                        timeout_secs,
                        tail_text(&format!("{stdout}\n{stderr}"), 1000)
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let mut found = None;
                for _ in 0..100 {
                    if let Some(raw) = crate::sys::reaped_status(pid) {
                        found = Some(raw);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                match found {
                    Some(raw) if raw & 0x7f == 0 => break (raw >> 8) & 0xff,
                    Some(raw) => break -(raw & 0x7f),
                    None => {
                        return Err(format!(
                            "{} の終了待ちに失敗しました: {e}",
                            program.display()
                        ))
                    }
                }
            }
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    if exit_code == 0 {
        Ok(ToolOutput { stdout, stderr })
    } else {
        Err(format!(
            "{} が失敗しました（終了コード{exit_code}）: {}",
            program.display(),
            tail_text(&format!("{stdout}\n{stderr}"), 1500)
        ))
    }
}

fn run_tool(name: &str, args: &[String], timeout_secs: u64) -> Result<ToolOutput, String> {
    let program = find_program(name).ok_or_else(|| {
        format!("{name} が見つかりません（btrfs-progsが同梱されていない可能性があります）")
    })?;
    run_program(&program, args, timeout_secs)
}

// ---------------------------------------------- filesystem labels ----
//
// sys.rs::partition_label recognises vfat/ext4/iso9660 but not
// btrfs, so pool discovery reads superblocks itself. The btrfs
// primary superblock sits at 64 KiB; magic "_BHRfS_M" at +0x40,
// the 256-byte label at +0x12b.

#[derive(Clone, Debug)]
struct BlockLabel {
    name: String,
    label: String,
    fstype: &'static str,
}

fn parse_btrfs_superblock(buf: &[u8]) -> Option<String> {
    const MAGIC_OFF: usize = 0x40;
    const LABEL_OFF: usize = 0x12b;
    const LABEL_LEN: usize = 256;
    if buf.len() <= LABEL_OFF || &buf[MAGIC_OFF..MAGIC_OFF + 8] != b"_BHRfS_M" {
        return None;
    }
    let raw = &buf[LABEL_OFF..buf.len().min(LABEL_OFF + LABEL_LEN)];
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    Some(String::from_utf8_lossy(&raw[..end]).trim().to_string())
}

/// (label, fstype) of one block device, read from its
/// superblock. Recognises btrfs, vfat, ext4 and iso9660 — the
/// four that matter for pool safety/discovery.
fn read_block_label(dev: &Path) -> Option<(String, &'static str)> {
    use std::io::{Seek, SeekFrom};
    let mut file = std::fs::File::open(dev).ok()?;
    let mut head = [0u8; 2048];
    let mut filled = 0;
    while filled < head.len() {
        match file.read(&mut head[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => break,
        }
    }
    if filled >= 512 {
        if &head[82..90] == b"FAT32   " {
            let label = String::from_utf8_lossy(&head[71..82]).trim().to_string();
            return Some((label, "vfat"));
        }
        if &head[54..62] == b"FAT16   " || &head[54..62] == b"FAT12   " {
            let label = String::from_utf8_lossy(&head[43..54]).trim().to_string();
            return Some((label, "vfat"));
        }
    }
    if filled >= 2048 && head[1024 + 56] == 0x53 && head[1024 + 57] == 0xef {
        let raw = &head[1024 + 120..1024 + 136];
        let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
        let label = String::from_utf8_lossy(&raw[..end]).trim().to_string();
        return Some((label, "ext4"));
    }
    // btrfs primary superblock at 64 KiB.
    let mut sb = [0u8; 1024];
    if file.seek(SeekFrom::Start(65536)).is_ok() && file.read_exact(&mut sb).is_ok() {
        if let Some(label) = parse_btrfs_superblock(&sb) {
            return Some((label, "btrfs"));
        }
    }
    // ISO9660 primary volume descriptor at sector 16 (32 KiB).
    let mut pvd = [0u8; 128];
    if file.seek(SeekFrom::Start(32768)).is_ok() && file.read_exact(&mut pvd).is_ok() {
        if pvd[0] == 1 && &pvd[1..6] == b"CD001" {
            let label = String::from_utf8_lossy(&pvd[40..72]).trim().to_string();
            return Some((label, "iso9660"));
        }
    }
    None
}

fn block_device_names() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/block")
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn is_virtual_block(name: &str) -> bool {
    name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("dm-")
        || name.starts_with("zram")
}

/// Labels of every real block device (whole disks + partitions).
fn scan_block_labels() -> Vec<BlockLabel> {
    let mut found = Vec::new();
    for name in block_device_names() {
        if is_virtual_block(&name) {
            continue;
        }
        let dev = Path::new("/dev").join(&name);
        if let Some((label, fstype)) = read_block_label(&dev) {
            found.push(BlockLabel {
                name,
                label,
                fstype,
            });
        }
    }
    found
}

/// Device names carrying this pool's btrfs label, sorted. A
/// mirror pool has one such device per member, all sharing the
/// label; mounting any one of them mounts the pool.
fn find_pool_devices(pool_id: &str) -> Vec<String> {
    let want = pool_label(pool_id);
    scan_block_labels()
        .into_iter()
        .filter(|b| b.fstype == "btrfs" && b.label == want)
        .map(|b| b.name)
        .collect()
}

/// Partition device names of a whole disk, from sysfs (reliable
/// for nvme/mmc naming, unlike string surgery).
fn partitions_of(disk: &str) -> Vec<String> {
    let base = Path::new("/sys/class/block").join(disk);
    let mut parts: Vec<String> = std::fs::read_dir(&base)
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| e.path().join("partition").exists())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    parts.sort();
    parts
}

/// Parent whole-disk name for a partition device name
/// (sda2 -> sda, nvme0n1p2 -> nvme0n1, mmcblk0p2 -> mmcblk0).
/// Same rule as sys::parent_disk, duplicated for standalone use.
fn parent_disk(part: &str) -> String {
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

fn read_sys_trim(path: &Path) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn disk_size_bytes(name: &str) -> u64 {
    let sectors: u64 = read_sys_trim(&Path::new("/sys/class/block").join(name).join("size"))
        .parse()
        .unwrap_or(0);
    sectors.saturating_mul(512)
}

fn disk_has_holders(name: &str) -> bool {
    // Device-mapper / RAID / etc. holders on the disk or any
    // partition, and slave relationships, mean something else
    // owns this disk.
    let base = Path::new("/sys/class/block");
    let mut check = vec![base.join(name)];
    for part in partitions_of(name) {
        check.push(base.join(part));
    }
    check.iter().any(|dir| {
        ["holders", "slaves"].iter().any(|sub| {
            std::fs::read_dir(dir.join(sub))
                .map(|mut it| it.next().is_some())
                .unwrap_or(false)
        })
    })
}

// ------------------------------------------------- disk safety checks ----

struct SafetyContext {
    labels: Vec<BlockLabel>,
    mounts: Vec<MountEntry>,
    /// Parent disks of active swap devices.
    swap_disks: Vec<String>,
}

fn safety_context() -> SafetyContext {
    let swap_disks = std::fs::read_to_string("/proc/swaps")
        .map(|text| {
            text.lines()
                .skip(1)
                .filter_map(|line| line.split_whitespace().next())
                .filter_map(|src| src.strip_prefix("/dev/"))
                .map(parent_disk)
                .collect()
        })
        .unwrap_or_default();
    SafetyContext {
        labels: scan_block_labels(),
        mounts: read_mounts(),
        swap_disks,
    }
}

fn labels_of_disk<'a>(ctx: &'a SafetyContext, disk: &str) -> Vec<&'a BlockLabel> {
    let parts = partitions_of(disk);
    ctx.labels
        .iter()
        .filter(|b| b.name == disk || parts.iter().any(|p| p == &b.name))
        .collect()
}

/// The disk holding the mounted /data, when persistence is live.
fn data_disk(ctx: &SafetyContext) -> Option<String> {
    ctx.mounts
        .iter()
        .find(|m| m.target == "/data")
        .and_then(|m| m.source.strip_prefix("/dev/").map(|name| parent_disk(name)))
}

fn is_boot_disk(ctx: &SafetyContext, disk: &str) -> bool {
    if data_disk(ctx).as_deref() == Some(disk) {
        return true;
    }
    labels_of_disk(ctx, disk).iter().any(|b| {
        b.label == ESP_LABEL
            || b.label == DATA_LABEL
            || (b.fstype == "iso9660" && b.label.to_uppercase().starts_with("YADOOS"))
    })
}

/// Why this disk must not be formatted into a pool, if it must
/// not. This is the single gate create_pool/add_device pass
/// every member through, re-checked immediately before mkfs /
/// device add (never trust a stale candidate list).
fn live_disk_blocked(name: &str, ctx: &SafetyContext) -> Option<String> {
    if !valid_disk_name(name) {
        return Some(format!("ディスク名が不正です: {name}"));
    }
    let sys = Path::new("/sys/class/block").join(name);
    if !sys.exists() {
        return Some("ディスクが見つかりません".to_string());
    }
    if sys.join("partition").exists() {
        return Some("パーティションです。全体ディスクを指定してください".to_string());
    }
    let dev = Path::new("/dev").join(name);
    match std::fs::metadata(&dev) {
        Ok(m) if m.file_type().is_block_device() => {}
        Ok(_) => return Some("ブロックデバイスではありません".to_string()),
        Err(_) => return Some("デバイスが見つかりません".to_string()),
    }
    let size = disk_size_bytes(name);
    if size < MIN_POOL_DISK_BYTES {
        return Some(format!(
            "容量不足（{}。最低 {} 必要）",
            fmt_size(size),
            fmt_size(MIN_POOL_DISK_BYTES)
        ));
    }
    if read_sys_trim(&sys.join("ro")) == "1" {
        return Some("読み取り専用デバイスです".to_string());
    }
    for b in labels_of_disk(ctx, name) {
        if b.label == ESP_LABEL || b.label == DATA_LABEL {
            return Some(format!(
                "YadoOSの{}パーティションを持つ起動/データディスクです",
                b.label
            ));
        }
        if b.fstype == "iso9660" && b.label.to_uppercase().starts_with("YADOOS") {
            return Some("YadoOSの起動メディアです".to_string());
        }
        if b.fstype == "btrfs" && b.label.starts_with(POOL_LABEL_PREFIX) {
            return Some(format!(
                "既存プール {} のメンバーです",
                b.label.trim_start_matches(POOL_LABEL_PREFIX)
            ));
        }
    }
    if data_disk(ctx).as_deref() == Some(name) {
        return Some("起動ディスク（/data）のため選択できません".to_string());
    }
    if let Some(m) = ctx.mounts.iter().find(|m| {
        m.source
            .strip_prefix("/dev/")
            .map(|src| parent_disk(src) == name)
            .unwrap_or(false)
    }) {
        return Some(format!(
            "マウント中のパーティションがあります（{}）",
            m.target
        ));
    }
    if ctx.swap_disks.iter().any(|d| d == name) {
        return Some("スワップとして使用中です".to_string());
    }
    if disk_has_holders(name) {
        return Some("RAID/device-mapper等が使用中です（holders/slaves）".to_string());
    }
    None
}

/// Re-judge one disk by pool rules (256 MiB minimum), ignoring
/// whatever `blocked` it arrived with — e.g. an installer
/// DiskInfo converted field-by-field, whose blocked reason may
/// be the installer's 8 GiB rule. Live state is re-read.
pub fn pool_disk_blocked(info: &PoolDiskInfo) -> Option<String> {
    if !Path::new("/sys/class/block").join(&info.name).exists()
        && info.size_bytes < MIN_POOL_DISK_BYTES
    {
        return Some(format!(
            "容量不足（{}。最低 {} 必要）",
            fmt_size(info.size_bytes),
            fmt_size(MIN_POOL_DISK_BYTES)
        ));
    }
    live_disk_blocked(&info.name, &safety_context())
}

/// Every whole disk, with pool-rule eligibility and reasons.
/// Boot/data/pool-member disks are included (flagged blocked)
/// so the UI can show why they cannot be picked.
pub fn candidate_disks() -> Vec<PoolDiskInfo> {
    let ctx = safety_context();
    let mut disks = Vec::new();
    for name in block_device_names() {
        if is_virtual_block(&name) {
            continue;
        }
        let sys = Path::new("/sys/class/block").join(&name);
        if sys.join("partition").exists() {
            continue;
        }
        let size_bytes = disk_size_bytes(&name);
        if size_bytes == 0 {
            continue;
        }
        let model = read_sys_trim(&sys.join("device/model"));
        let removable = read_sys_trim(&sys.join("removable")) == "1";
        let mut serial = read_sys_trim(&sys.join("device/serial"));
        if serial.is_empty() {
            serial = read_sys_trim(&sys.join("serial"));
        }
        if serial.is_empty() {
            serial = read_sys_trim(&sys.join("device/wwid"));
        }
        let logical_block_size: u64 = read_sys_trim(&sys.join("queue/logical_block_size"))
            .parse()
            .unwrap_or(512);
        disks.push(PoolDiskInfo {
            is_boot: is_boot_disk(&ctx, &name),
            blocked: live_disk_blocked(&name, &ctx),
            name,
            model: if model.is_empty() {
                "(不明)".to_string()
            } else {
                model
            },
            serial,
            size_bytes,
            removable,
            logical_block_size,
        });
    }
    disks
}

// ------------------------------------------------------------- status ----

/// Non-zero counters from `btrfs device stats` output
/// ("[/dev/sdb].write_io_errs 3" lines).
fn parse_device_stats(text: &str) -> Vec<(String, u64)> {
    let mut bad = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(key), Some(value)) = (parts.next(), parts.next()) {
            if key.contains('.') {
                if let Ok(n) = value.parse::<u64>() {
                    if n > 0 {
                        bad.push((key.to_string(), n));
                    }
                }
            }
        }
    }
    bad
}

/// Status of one pool. `def: None` is the default pool (/data).
/// Capacity comes from statvfs and is only reported for a pool
/// that is actually mounted (an unmounted pool must not borrow
/// /data's numbers); health reflects `btrfs device stats` when
/// it can be obtained and says so when it cannot.
pub fn pool_status(data_dir: &Path, def: Option<&PoolDef>) -> PoolStatus {
    let Some(def) = def else {
        let mount = mount_at(data_dir);
        let (total, free) = statvfs_bytes(data_dir);
        let health = match &mount {
            Some(m) => format!("正常（既定プール、{}）", m.fstype),
            None => "未マウント（/dataがマウントポイントではありません。開発モードでは通常です）"
                .to_string(),
        };
        return PoolStatus {
            id: DEFAULT_POOL_ID.to_string(),
            name: "既定プール".to_string(),
            kind: "single".to_string(),
            members: Vec::new(),
            mounted: mount.is_some(),
            total_bytes: total,
            free_bytes: free,
            health,
        };
    };
    let mount_path = pool_mount(data_dir, &def.id);
    let mount = mount_at(&mount_path);
    let mounted = mount.is_some();
    let (total, free) = if mounted {
        statvfs_bytes(&mount_path)
    } else {
        (0, 0)
    };
    let devices = find_pool_devices(&def.id);
    let mut notes: Vec<String> = Vec::new();
    if !def.members.is_empty() && devices.len() < def.members.len() {
        notes.push(format!(
            "定義メンバー{}台のうちラベル {} のデバイスが{}台しか見つかりません",
            def.members.len(),
            pool_label(&def.id),
            devices.len()
        ));
    }
    let health = match &mount {
        None => {
            if devices.is_empty() {
                format!(
                    "未マウント（ラベル {} のデバイスが見つかりません。ディスク未接続か未作成です）",
                    pool_label(&def.id)
                )
            } else {
                format!(
                    "未マウント（デバイス {} はあります）",
                    devices
                        .iter()
                        .map(|d| format!("/dev/{d}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        }
        Some(m) if m.fstype != "btrfs" => format!(
            "異常: {} に {} がマウントされています（btrfsではありません）",
            mount_path.display(),
            m.fstype
        ),
        Some(_) => {
            let arg = mount_path.to_string_lossy().into_owned();
            match run_tool("btrfs", &["device".into(), "stats".into(), arg], 15) {
                Ok(out) => {
                    let bad = parse_device_stats(&out.stdout);
                    if bad.is_empty() && out.stderr.trim().is_empty() {
                        "正常（btrfs device stats エラーなし）".to_string()
                    } else if bad.is_empty() {
                        format!(
                            "マウント中（btrfs device stats エラーなし、警告: {}）",
                            tail_text(&out.stderr, 300)
                        )
                    } else {
                        format!(
                            "異常: btrfs device stats にエラーがあります（{}）",
                            bad.iter()
                                .map(|(k, n)| format!("{k}={n}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    }
                }
                Err(e) => format!("マウント中（健康状態を取得できません: {e}）"),
            }
        }
    };
    let health = if notes.is_empty() {
        health
    } else {
        format!("{health}。{}", notes.join("。"))
    };
    PoolStatus {
        id: def.id.clone(),
        name: def.name.clone(),
        kind: def.kind.clone(),
        members: def.members.clone(),
        mounted,
        total_bytes: total,
        free_bytes: free,
        health,
    }
}

// ------------------------------------------------------ mount / create ----

fn ensure_pool_vms(mount_path: &Path) -> Result<(), String> {
    let vms = mount_path.join("vms");
    std::fs::create_dir_all(&vms)
        .map_err(|e| format!("{} を作成できません: {e}", vms.display()))?;
    sync_dir(mount_path);
    Ok(())
}

/// Mount a pool by its filesystem label at `<data>/pools/<id>`
/// (creating the mountpoint and `vms/` inside). Already mounted
/// with the right label is success. Refuses to mount over a
/// non-empty directory (existing files would be hidden, never
/// overwritten) or over another filesystem, and never mounts
/// degraded: a mirror with a missing member fails loudly.
pub fn ensure_mounted(data_dir: &Path, def: &PoolDef) -> Result<String, String> {
    if def.id == DEFAULT_POOL_ID {
        return Ok("既定プールは/dataそのものです".to_string());
    }
    validate_def(def, false)?;
    let mount_path = pool_mount(data_dir, &def.id);
    if let Some(m) = mount_at(&mount_path) {
        if m.fstype != "btrfs" {
            return Err(format!(
                "{} には既に {} がマウントされています（プール {} ではありません）",
                mount_path.display(),
                m.fstype,
                def.id
            ));
        }
        let source_label = m
            .source
            .strip_prefix("/dev/")
            .and_then(|name| read_block_label(&Path::new("/dev").join(name)))
            .map(|(label, _)| label)
            .unwrap_or_default();
        if source_label != pool_label(&def.id) {
            return Err(format!(
                "{} には別のbtrfs（ラベル {source_label}）がマウントされています",
                mount_path.display()
            ));
        }
        ensure_pool_vms(&mount_path)?;
        return Ok(format!(
            "プール {} は既に {} にマウントされています",
            def.id,
            mount_path.display()
        ));
    }
    let devices = find_pool_devices(&def.id);
    if devices.is_empty() {
        return Err(format!(
            "ラベル {} のデバイスが見つかりません（定義メンバー: {}）。ディスクが接続されているか、プールが作成済みか確認してください",
            pool_label(&def.id),
            if def.members.is_empty() {
                "(なし)".to_string()
            } else {
                def.members.join(", ")
            }
        ));
    }
    // Mountpoint: create if needed, but never hide existing files.
    match std::fs::symlink_metadata(&mount_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "{} がシンボリックリンクのためマウントしません",
                mount_path.display()
            ));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(format!(
                "{} がディレクトリではないためマウントしません",
                mount_path.display()
            ));
        }
        Ok(_) => {
            let mut entries = std::fs::read_dir(&mount_path)
                .map_err(|e| format!("{} を読めません: {e}", mount_path.display()))?;
            if let Some(first) = entries.next() {
                let name = first
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .unwrap_or_default();
                return Err(format!(
                    "{} に既存ファイル（{name} 等）があるためマウントしません（上書き・隠蔽を避けるため）。中身を確認して空にしてください",
                    mount_path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(&mount_path)
                .map_err(|e| format!("{} を作成できません: {e}", mount_path.display()))?;
        }
        Err(e) => return Err(format!("{} を確認できません: {e}", mount_path.display())),
    }
    // Register every member with the kernel first: multi-device
    // btrfs mounts need all devices scanned (there is no udev
    // here to do it). Best effort — a single-device pool mounts
    // fine without it, and a real failure surfaces at mount.
    let dev_paths: Vec<String> = devices.iter().map(|d| format!("/dev/{d}")).collect();
    let mut scan_args = vec!["device".to_string(), "scan".to_string()];
    scan_args.extend(dev_paths.iter().cloned());
    let _ = run_tool("btrfs", &scan_args, 30);
    // Mount via syscall (this OS ships no util-linux mount).
    extern "C" {
        fn mount(
            source: *const u8,
            target: *const u8,
            fstype: *const u8,
            flags: u64,
            data: *const std::ffi::c_void,
        ) -> i32;
    }
    const MS_NOSUID: u64 = 2;
    const MS_NODEV: u64 = 4;
    const MS_NOEXEC: u64 = 8;
    const MS_NOATIME: u64 = 1024;
    let source = CString::new(dev_paths[0].clone()).unwrap();
    let target = CString::new(mount_path.as_os_str().as_bytes())
        .map_err(|_| "マウント先パスが不正です".to_string())?;
    let fstype = CString::new("btrfs").unwrap();
    // noatime is a VFS flag, not a btrfs option string: passing
    // it as mount data makes btrfs reject with EINVAL.
    let rc = unsafe {
        mount(
            source.as_ptr() as *const u8,
            target.as_ptr() as *const u8,
            fstype.as_ptr() as *const u8,
            MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_NOATIME,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        let degraded_hint = if devices.len() < def.members.len() {
            "。メンバーが不足しているため、degradedマウントは自動では行いません"
        } else {
            ""
        };
        return Err(format!(
            "プール {}（{}）を {} にマウントできません: {err}（btrfsカーネルモジュールが読み込まれているか確認してください）{degraded_hint}",
            def.id,
            dev_paths.join(", "),
            mount_path.display()
        ));
    }
    if !is_mounted_btrfs(&mount_path) {
        return Err(format!(
            "プール {} のマウント後に {} でbtrfsを確認できませんでした",
            def.id,
            mount_path.display()
        ));
    }
    ensure_pool_vms(&mount_path)?;
    Ok(format!(
        "プール {}（{}）を {} にマウントしました",
        def.id,
        dev_paths.join(", "),
        mount_path.display()
    ))
}

/// Format the member disks as a new btrfs pool and mount it.
/// DESTRUCTIVE: every member disk is erased. Requires
/// `confirm == "FORMAT <id>"` exactly, re-runs the full safety
/// gate on every member immediately before mkfs, and refuses if
/// a filesystem with this pool's label already exists anywhere.
pub fn create_pool(data_dir: &Path, def: &PoolDef, confirm: &str) -> Result<String, String> {
    check_confirm(def, confirm)?;
    validate_def(def, true)?;
    let mount_path = pool_mount(data_dir, &def.id);
    if mount_at(&mount_path).is_some() {
        return Err(format!(
            "{} は既にマウントされています。既存プールを上書きしません",
            mount_path.display()
        ));
    }
    if let Ok(mut entries) = std::fs::read_dir(&mount_path) {
        if entries.next().is_some() {
            return Err(format!(
                "{} に既存ファイルがあるため作成しません（中身を確認して空にしてください）",
                mount_path.display()
            ));
        }
    }
    let existing = find_pool_devices(&def.id);
    if !existing.is_empty() {
        return Err(format!(
            "ラベル {} の既存ファイルシステムが {} にあります。同じIDのプールは作成しません",
            pool_label(&def.id),
            existing
                .iter()
                .map(|d| format!("/dev/{d}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let ctx = safety_context();
    for member in &def.members {
        if let Some(reason) = live_disk_blocked(member, &ctx) {
            return Err(format!("ディスク {member} は使用できません: {reason}"));
        }
    }
    let mkfs = find_program("mkfs.btrfs").ok_or_else(|| {
        "mkfs.btrfs が見つかりません（btrfs-progsが同梱されていない可能性があります）".to_string()
    })?;
    let mut args: Vec<String> = vec!["-f".to_string(), "-L".to_string(), pool_label(&def.id)];
    if def.kind == "mirror" {
        args.extend([
            "-d".to_string(),
            "raid1".to_string(),
            "-m".to_string(),
            "raid1".to_string(),
        ]);
    } else {
        // Explicit single data profile: mkfs.btrfs would
        // otherwise default multi-device pools to raid0.
        // Metadata stays redundant where possible (dup on one
        // disk, raid1 across several) without mirroring data.
        args.extend(["-d".to_string(), "single".to_string()]);
        args.extend([
            "-m".to_string(),
            if def.members.len() >= 2 {
                "raid1".to_string()
            } else {
                "dup".to_string()
            },
        ]);
    }
    for member in &def.members {
        args.push(format!("/dev/{member}"));
    }
    run_program(&mkfs, &args, 1800).map_err(|e| {
        format!(
            "プール {} のフォーマットに失敗しました（対象: {}）: {e}",
            def.id,
            def.members.join(", ")
        )
    })?;
    sync_all_disks();
    ensure_mounted(data_dir, def).map_err(|e| {
        format!(
            "プール {} はフォーマット済み（ラベル {}）ですがマウントできませんでした。定義を保存し、原因を直してから再マウントしてください: {e}",
            def.id,
            pool_label(&def.id)
        )
    })?;
    Ok(format!(
        "プール {}（{}、メンバー {}）を作成し {} にマウントしました",
        def.id,
        def.kind,
        def.members.join(", "),
        mount_path.display()
    ))
}

/// Add one disk to an existing pool. DESTRUCTIVE for the added
/// disk (same confirmation + safety gate as create_pool). For a
/// mirror pool a background balance converting data/metadata to
/// raid1 is started; for single the capacity simply grows
/// (existing chunks are not rebalanced). `def.members` is
/// updated on success — including when only the balance start
/// fails, which is reported as a warning in the Ok message so
/// the caller still persists the new member list.
pub fn add_device(
    data_dir: &Path,
    def: &mut PoolDef,
    disk: &str,
    confirm: &str,
) -> Result<String, String> {
    check_confirm(def, confirm)?;
    validate_def(def, false)?;
    if !valid_disk_name(disk) {
        return Err(format!("ディスク名が不正です: {disk}"));
    }
    if def.members.iter().any(|m| m == disk) {
        return Err(format!(
            "ディスク {disk} は既にプール {} のメンバーです",
            def.id
        ));
    }
    let ctx = safety_context();
    if let Some(reason) = live_disk_blocked(disk, &ctx) {
        return Err(format!("ディスク {disk} は使用できません: {reason}"));
    }
    if find_program("btrfs").is_none() {
        return Err(
            "btrfs が見つかりません（btrfs-progsが同梱されていない可能性があります）".to_string(),
        );
    }
    ensure_mounted(data_dir, def)?;
    let mount_path = pool_mount(data_dir, &def.id);
    run_tool(
        "btrfs",
        &[
            "device".to_string(),
            "add".to_string(),
            "-f".to_string(),
            format!("/dev/{disk}"),
            mount_path.to_string_lossy().into_owned(),
        ],
        900,
    )
    .map_err(|e| format!("ディスク {disk} をプール {} に追加できません: {e}", def.id))?;
    def.members.push(disk.to_string());
    sync_all_disks();
    if def.kind == "mirror" {
        match run_tool(
            "btrfs",
            &[
                "balance".to_string(),
                "start".to_string(),
                "--bg".to_string(),
                "-dconvert=raid1".to_string(),
                "-mconvert=raid1".to_string(),
                mount_path.to_string_lossy().into_owned(),
            ],
            120,
        ) {
            Ok(_) => Ok(format!(
                "ディスク {disk} をプール {} に追加し、raid1へのbalance変換をバックグラウンドで開始しました（完了までは冗長化されません）",
                def.id
            )),
            Err(e) => Ok(format!(
                "ディスク {disk} をプール {} に追加しましたが、raid1へのbalance変換を開始できませんでした。手動で balance start -dconvert=raid1 -mconvert=raid1 を実行してください: {e}",
                def.id
            )),
        }
    } else {
        Ok(format!(
            "ディスク {disk} をプール {} に追加しました（容量が増えました。既存データの再配置は行いません）",
            def.id
        ))
    }
}

// ---------------------------------------------------------- VM links ----
//
// A pool VM's real disk images live at <pool>/vms/<id>/<name>;
// <data>/vms/<id>/<name> is a symlink to the real file so every
// existing path (QEMU, backup, upload) keeps working.

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_sibling(dir: &Path, name: &str, tag: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(".{name}.{tag}-{}-{n}", std::process::id()))
}

/// Copy a (possibly sparse, possibly huge) VM disk image,
/// preserving holes via SEEK_DATA/SEEK_HOLE where the
/// filesystem supports it and skipping all-zero chunks where it
/// does not. A plain fs::copy across filesystems would inflate
/// a sparse qcow2/raw image to its full virtual size.
fn copy_sparse(src_path: &Path, dst_path: &Path) -> Result<(), String> {
    use std::os::unix::fs::FileExt as _;
    let src = std::fs::File::open(src_path)
        .map_err(|e| format!("{} を開けません: {e}", src_path.display()))?;
    let meta = src
        .metadata()
        .map_err(|e| format!("{} を確認できません: {e}", src_path.display()))?;
    let size = meta.len();
    let dst = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst_path)
        .map_err(|e| format!("{} を作成できません: {e}", dst_path.display()))?;
    let _ = dst.set_permissions(meta.permissions());

    extern "C" {
        fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
    }
    const SEEK_DATA: i32 = 3;
    const SEEK_HOLE: i32 = 4;
    let seek = |offset: u64, whence: i32| -> Result<u64, i32> {
        let rc = unsafe { lseek(src.as_raw_fd(), offset as i64, whence) };
        if rc < 0 {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
        } else {
            Ok(rc as u64)
        }
    };
    let copy_range = |from: u64, to: u64, skip_zero: bool| -> Result<(), String> {
        let mut buf = vec![0u8; 1024 * 1024];
        let mut pos = from;
        while pos < to {
            let want = ((to - pos) as usize).min(buf.len());
            src.read_exact_at(&mut buf[..want], pos)
                .map_err(|e| format!("{} の読み取りに失敗しました: {e}", src_path.display()))?;
            if !(skip_zero && buf[..want].iter().all(|b| *b == 0)) {
                dst.write_all_at(&buf[..want], pos)
                    .map_err(|e| format!("{} の書き込みに失敗しました: {e}", dst_path.display()))?;
            }
            pos += want as u64;
        }
        Ok(())
    };

    let result = (|| -> Result<(), String> {
        if size == 0 {
            return Ok(());
        }
        match seek(0, SEEK_DATA) {
            // ENXIO: no data extents at all (fully sparse).
            Err(19) => Ok(()),
            // EINVAL: filesystem has no hole reporting.
            Err(22) => copy_range(0, size, true),
            Err(errno) => Err(format!(
                "{} のSEEK_DATAに失敗しました（errno {errno}）",
                src_path.display()
            )),
            Ok(mut pos) => loop {
                let hole = seek(pos, SEEK_HOLE).map_err(|errno| {
                    format!(
                        "{} のSEEK_HOLEに失敗しました（errno {errno}）",
                        src_path.display()
                    )
                })?;
                copy_range(pos, hole.min(size), false)?;
                if hole >= size {
                    return Ok(());
                }
                match seek(hole, SEEK_DATA) {
                    Ok(next) => pos = next,
                    Err(19) => return Ok(()),
                    Err(errno) => {
                        return Err(format!(
                            "{} のSEEK_DATAに失敗しました（errno {errno}）",
                            src_path.display()
                        ))
                    }
                }
            },
        }
    })();
    result?;
    dst.set_len(size)
        .map_err(|e| format!("{} のサイズ設定に失敗しました: {e}", dst_path.display()))?;
    dst.sync_all()
        .map_err(|e| format!("{} の同期に失敗しました: {e}", dst_path.display()))?;
    Ok(())
}

enum LinkPlan {
    /// Real file exists (or neither exists yet): just create
    /// the symlink. A dangling symlink is intentional for a
    /// brand-new VM — creating the disk through the historic
    /// path then creates it on the pool.
    CreateLink,
    /// Symlink exists but points elsewhere: replace it.
    ReplaceLink,
    /// Real file only on /data: move it to the pool, then link.
    MoveToPool,
    AlreadyOk,
}

/// Make `<data>/vms/<vm-id>/<disk>` a symlink to the real image
/// on the pool for every named disk, moving existing /data
/// files onto the pool first. No-op for the default pool.
///
/// Fails without touching anything when the pool is not mounted
/// as btrfs (writing would land on the underlying /data), when
/// both a pool file and a /data file exist (ambiguous which is
/// current), or when either side is an unexpected file type.
/// All disks are preflighted before any is moved. Idempotent.
pub fn ensure_vm_links(
    data_dir: &Path,
    vm_id: u32,
    pool_id: &str,
    disk_names: &[String],
) -> Result<(), String> {
    ensure_vm_links_inner(data_dir, vm_id, pool_id, disk_names, true)
}

fn ensure_vm_links_inner(
    data_dir: &Path,
    vm_id: u32,
    pool_id: &str,
    disk_names: &[String],
    require_mounted: bool,
) -> Result<(), String> {
    if pool_id == DEFAULT_POOL_ID {
        return Ok(());
    }
    if !valid_pool_id(pool_id) {
        return Err(format!("プールIDが不正です: {pool_id}"));
    }
    let mut seen: Vec<&str> = Vec::new();
    for name in disk_names {
        let plain = !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\0');
        if !plain {
            return Err(format!("ディスクファイル名が不正です: {name}"));
        }
        if seen.contains(&name.as_str()) {
            return Err(format!("ディスクファイル名が重複しています: {name}"));
        }
        seen.push(name);
    }
    let mount_path = pool_mount(data_dir, pool_id);
    if require_mounted && !is_mounted_btrfs(&mount_path) {
        return Err(format!(
            "プール {pool_id} が {} にbtrfsとしてマウントされていないため中止しました（下層の/dataへVMディスクを書かないため）",
            mount_path.display()
        ));
    }
    let data_abs = canonical_or_normalize(data_dir);
    let pool_root = if require_mounted {
        canonical_or_normalize(&mount_path)
    } else {
        data_abs.join("pools").join(pool_id)
    };
    let pool_vm_dir = pool_root.join("vms").join(vm_id.to_string());
    let data_vm_dir = data_abs.join("vms").join(vm_id.to_string());

    // Preflight every disk before mutating any of them.
    let mut plans: Vec<(String, PathBuf, PathBuf, LinkPlan)> = Vec::new();
    for name in disk_names {
        let real = pool_vm_dir.join(name);
        let link = data_vm_dir.join(name);
        let real_meta = std::fs::symlink_metadata(&real).ok();
        let link_meta = std::fs::symlink_metadata(&link).ok();
        let plan = match (&real_meta, &link_meta) {
            (Some(meta), _) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(format!(
                    "プール側の {} が通常ファイルではありません。中止しました",
                    real.display()
                ));
            }
            (Some(_), None) => LinkPlan::CreateLink,
            (Some(_), Some(meta)) if meta.file_type().is_symlink() => {
                let target = std::fs::read_link(&link).unwrap_or_default();
                let resolved = if target.is_absolute() {
                    normalize_path(&target)
                } else {
                    normalize_path(&data_vm_dir.join(&target))
                };
                if target == real {
                    LinkPlan::AlreadyOk
                } else if resolved == normalize_path(&real) {
                    LinkPlan::ReplaceLink
                } else {
                    return Err(format!(
                        "{} は別の場所（{}）へのリンクで、プール側にも実体があります。どちらが正か判断できないため中止しました",
                        link.display(),
                        target.display()
                    ));
                }
            }
            (Some(_), Some(_)) => {
                return Err(format!(
                    "プール側 {} と/data側 {} の両方に実ファイルがあります。どちらが正か判断できないため中止しました",
                    real.display(),
                    link.display()
                ));
            }
            (None, None) => LinkPlan::CreateLink,
            (None, Some(meta)) if meta.is_file() && !meta.file_type().is_symlink() => {
                LinkPlan::MoveToPool
            }
            (None, Some(meta)) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "{} はリンクですがプール側に実体がありません。中止しました",
                    link.display()
                ));
            }
            (None, Some(_)) => {
                return Err(format!(
                    "{} が通常ファイルではありません。中止しました",
                    link.display()
                ));
            }
        };
        plans.push((name.clone(), real, link, plan));
    }

    std::fs::create_dir_all(&pool_vm_dir)
        .map_err(|e| format!("{} を作成できません: {e}", pool_vm_dir.display()))?;
    std::fs::create_dir_all(&data_vm_dir)
        .map_err(|e| format!("{} を作成できません: {e}", data_vm_dir.display()))?;

    for (name, real, link, plan) in plans {
        match plan {
            LinkPlan::AlreadyOk => {}
            LinkPlan::CreateLink => {
                std::os::unix::fs::symlink(&real, &link)
                    .map_err(|e| format!("{} へのリンクを作成できません: {e}", link.display()))?;
            }
            LinkPlan::ReplaceLink => {
                let tmp = temp_sibling(&data_vm_dir, &name, "poollink");
                std::os::unix::fs::symlink(&real, &tmp)
                    .map_err(|e| format!("リンクを作成できません: {e}"))?;
                if let Err(e) = std::fs::rename(&tmp, &link) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(format!(
                        "{} のリンクを張り替えられません: {e}",
                        link.display()
                    ));
                }
            }
            LinkPlan::MoveToPool => {
                // Copy to a temp name on the pool, rename into
                // place, then atomically rename a symlink over
                // the /data original. The original is only
                // replaced once the pool copy is synced; any
                // failure before that leaves it untouched, and
                // a failure after rolls the pool copy back.
                let tmp_real = temp_sibling(&pool_vm_dir, &name, "poolmove");
                if let Err(e) = copy_sparse(&link, &tmp_real) {
                    let _ = std::fs::remove_file(&tmp_real);
                    return Err(format!("{} をプールへ移動できません: {e}", link.display()));
                }
                if std::fs::symlink_metadata(&real).is_ok() {
                    let _ = std::fs::remove_file(&tmp_real);
                    return Err(format!(
                        "移動中にプール側 {} が現れたため中止しました（元のファイルは無事です）",
                        real.display()
                    ));
                }
                if let Err(e) = std::fs::rename(&tmp_real, &real) {
                    let _ = std::fs::remove_file(&tmp_real);
                    return Err(format!("{} へ配置できません: {e}", real.display()));
                }
                sync_dir(&pool_vm_dir);
                let tmp_link = temp_sibling(&data_vm_dir, &name, "poollink");
                let linked = std::os::unix::fs::symlink(&real, &tmp_link)
                    .and_then(|_| std::fs::rename(&tmp_link, &link));
                if let Err(e) = linked {
                    let _ = std::fs::remove_file(&tmp_link);
                    let _ = std::fs::remove_file(&real);
                    sync_dir(&pool_vm_dir);
                    return Err(format!(
                        "{} をリンクに置換できません（元のファイルは無事です）: {e}",
                        link.display()
                    ));
                }
            }
        }
        sync_dir(&data_vm_dir);
    }
    sync_dir(&pool_vm_dir);
    Ok(())
}

/// Best-effort removal of a deleted VM's real disk images from
/// its pool. No-op for the default pool, and deliberately
/// no-op while the pool is unmounted (the real files are
/// unreachable then; whatever sits under the mountpoint on
/// /data is not the pool's to delete).
pub fn remove_vm_pool_files(data_dir: &Path, vm_id: u32, pool_id: &str) {
    remove_vm_pool_files_inner(data_dir, vm_id, pool_id, true);
}

fn remove_vm_pool_files_inner(data_dir: &Path, vm_id: u32, pool_id: &str, require_mounted: bool) {
    if pool_id == DEFAULT_POOL_ID || !valid_pool_id(pool_id) {
        return;
    }
    let mount_path = pool_mount(data_dir, pool_id);
    if require_mounted && !is_mounted_btrfs(&mount_path) {
        return;
    }
    let dir = mount_path.join("vms").join(vm_id.to_string());
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            let _ = std::fs::remove_dir_all(&dir);
        }
        Ok(_) => {
            let _ = std::fs::remove_file(&dir);
        }
        Err(_) => {}
    }
    sync_dir(&mount_path.join("vms"));
}

// -------------------------------------------------------------- tests ----

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write as _};

    fn def(id: &str, kind: &str, members: &[&str]) -> PoolDef {
        PoolDef {
            id: id.to_string(),
            name: format!("プール{id}"),
            kind: kind.to_string(),
            members: members.iter().map(|m| m.to_string()).collect(),
            created: 1_700_000_000,
        }
    }

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("yadoos-pool-test-{tag}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn valid_pool_id_rules() {
        assert!(valid_pool_id("a"));
        assert!(valid_pool_id("pool-1"));
        assert!(valid_pool_id(&"x".repeat(24)));
        assert!(!valid_pool_id(""));
        assert!(!valid_pool_id(&"x".repeat(25)));
        assert!(!valid_pool_id("default"));
        assert!(!valid_pool_id("Pool"));
        assert!(!valid_pool_id("pool_1"));
        assert!(!valid_pool_id("pool/1"));
        assert!(!valid_pool_id("プール"));
    }

    #[test]
    fn render_parse_roundtrip() {
        let pools = vec![
            PoolDef {
                id: "fast".into(),
                name: "高速 プール;:,=%\n改行".into(),
                kind: "mirror".into(),
                members: vec!["sdb".into(), "nvme1n1".into()],
                created: 1_700_000_000,
            },
            PoolDef {
                id: "archive-2".into(),
                name: String::new(),
                kind: "single".into(),
                members: vec!["sdc".into()],
                created: -1,
            },
        ];
        let rendered = render_pools(&pools);
        assert!(!rendered.contains('\n'));
        assert_eq!(parse_pools(&rendered).unwrap(), pools);
        // Full config line form is accepted too.
        assert_eq!(parse_pools(&format!("pools={rendered}")).unwrap(), pools);
        assert_eq!(parse_pools("").unwrap(), Vec::new());
        assert_eq!(parse_pools("pools=").unwrap(), Vec::new());
        assert_eq!(render_pools(&[]), "");
    }

    #[test]
    fn parse_rejects_garbage() {
        assert!(parse_pools("default:single:1:x:sdb").is_err());
        assert!(parse_pools("p1:raid5:1:x:sdb").is_err());
        assert!(parse_pools("p1:single:notime:x:sdb").is_err());
        assert!(parse_pools("p1:single:1:%zz:sdb").is_err());
        assert!(parse_pools("p1:single:1:x:").is_err());
        assert!(parse_pools("p1:single:1:x:/dev/sdb").is_err());
        assert!(parse_pools("p1:single:1:x:sdb;p1:single:1:y:sdc").is_err());
        assert!(parse_pools("p1:single:1:x:sdb;p2:single:1:y:sdb").is_err());
        assert!(parse_pools("nonsense").is_err());
    }

    #[test]
    fn pool_mount_paths() {
        let data = Path::new("/data");
        assert_eq!(pool_mount(data, "default"), PathBuf::from("/data"));
        assert_eq!(pool_mount(data, "fast"), PathBuf::from("/data/pools/fast"));
        assert_eq!(pool_label("fast"), "YADOPOOL-fast");
    }

    #[test]
    fn confirm_mismatch_refuses_before_touching_disks() {
        let tmp = TempDir::new("confirm");
        let d = def("fast", "single", &["sdb"]);
        let err = create_pool(&tmp.0, &d, "FORMAT wrong").unwrap_err();
        assert!(err.contains("FORMAT fast"), "{err}");
        assert!(create_pool(&tmp.0, &d, "format fast").is_err());
        assert!(create_pool(&tmp.0, &d, "").is_err());
        let mut d2 = def("fast", "mirror", &["sdb", "sdc"]);
        let err = add_device(&tmp.0, &mut d2, "sdd", "yes").unwrap_err();
        assert!(err.contains("FORMAT fast"), "{err}");
        assert_eq!(d2.members, vec!["sdb".to_string(), "sdc".to_string()]);
    }

    #[test]
    fn mirror_needs_two_disks() {
        let tmp = TempDir::new("mirror1");
        let d = def("fast", "mirror", &["sdb"]);
        let err = create_pool(&tmp.0, &d, "FORMAT fast").unwrap_err();
        assert!(err.contains("2台以上"), "{err}");
    }

    #[test]
    fn ensure_vm_links_moves_file_and_links() {
        let tmp = TempDir::new("links");
        let data = &tmp.0;
        let vm_dir = data.join("vms/7");
        std::fs::create_dir_all(&vm_dir).unwrap();
        // Sparse image: data at both ends, hole in the middle.
        let mut f = std::fs::File::create(vm_dir.join("disk.qcow2")).unwrap();
        f.write_all(b"HEAD").unwrap();
        f.seek(SeekFrom::Start(1024 * 1024)).unwrap();
        f.write_all(b"TAIL").unwrap();
        drop(f);
        let disks = vec!["disk.qcow2".to_string(), "disk2.qcow2".to_string()];
        ensure_vm_links_inner(data, 7, "fast", &disks, false).unwrap();
        let real = data.join("pools/fast/vms/7/disk.qcow2");
        assert!(real.is_file());
        assert_eq!(std::fs::metadata(&real).unwrap().len(), 1024 * 1024 + 4);
        let content = std::fs::read(&real).unwrap();
        assert_eq!(&content[..4], b"HEAD");
        assert_eq!(&content[content.len() - 4..], b"TAIL");
        assert!(content[100..1000].iter().all(|b| *b == 0));
        let link = vm_dir.join("disk.qcow2");
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_link(&link).unwrap(), real);
        // Writing through the historic path lands on the pool.
        std::fs::write(&link, b"via-link").unwrap();
        assert_eq!(std::fs::read(&real).unwrap(), b"via-link");
        // A not-yet-created disk gets a dangling link, so its
        // creation through /data lands on the pool too.
        let link2 = vm_dir.join("disk2.qcow2");
        assert!(std::fs::symlink_metadata(&link2)
            .unwrap()
            .file_type()
            .is_symlink());
        std::fs::write(&link2, b"new-disk").unwrap();
        assert_eq!(
            std::fs::read(data.join("pools/fast/vms/7/disk2.qcow2")).unwrap(),
            b"new-disk"
        );
        // Idempotent second run.
        ensure_vm_links_inner(data, 7, "fast", &disks, false).unwrap();
        // Default pool is a no-op.
        ensure_vm_links(data, 7, "default", &disks).unwrap();
    }

    #[test]
    fn ensure_vm_links_refuses_unmounted_pool() {
        let tmp = TempDir::new("unmounted");
        let data = &tmp.0;
        let vm_dir = data.join("vms/3");
        std::fs::create_dir_all(&vm_dir).unwrap();
        std::fs::write(vm_dir.join("disk.qcow2"), b"keep-me").unwrap();
        let disks = vec!["disk.qcow2".to_string()];
        let err = ensure_vm_links(data, 3, "fast", &disks).unwrap_err();
        assert!(err.contains("マウントされていない"), "{err}");
        // Untouched: still a regular file, nothing under pools/.
        assert_eq!(
            std::fs::read(vm_dir.join("disk.qcow2")).unwrap(),
            b"keep-me"
        );
        assert!(!data.join("pools/fast/vms/3/disk.qcow2").exists());
    }

    #[test]
    fn ensure_vm_links_conflict_preflights_all() {
        let tmp = TempDir::new("conflict");
        let data = &tmp.0;
        std::fs::create_dir_all(data.join("vms/9")).unwrap();
        std::fs::create_dir_all(data.join("pools/fast/vms/9")).unwrap();
        std::fs::write(data.join("vms/9/a.qcow2"), b"data-a").unwrap();
        std::fs::write(data.join("vms/9/b.qcow2"), b"data-b").unwrap();
        std::fs::write(data.join("pools/fast/vms/9/b.qcow2"), b"pool-b").unwrap();
        let disks = vec!["a.qcow2".to_string(), "b.qcow2".to_string()];
        let err = ensure_vm_links_inner(data, 9, "fast", &disks, false).unwrap_err();
        assert!(err.contains("両方に実ファイル"), "{err}");
        // Preflight: a.qcow2 was not moved either.
        assert_eq!(
            std::fs::read(data.join("vms/9/a.qcow2")).unwrap(),
            b"data-a"
        );
        assert!(!data.join("pools/fast/vms/9/a.qcow2").exists());
    }

    #[test]
    fn remove_vm_pool_files_cleans_pool_side() {
        let tmp = TempDir::new("remove");
        let dir = tmp.0.join("pools/fast/vms/5");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("disk.qcow2"), b"x").unwrap();
        remove_vm_pool_files_inner(&tmp.0, 5, "fast", false);
        assert!(!dir.exists());
        // Default pool never deletes.
        let keep = tmp.0.join("vms/5");
        std::fs::create_dir_all(&keep).unwrap();
        remove_vm_pool_files(&tmp.0, 5, "default");
        assert!(keep.exists());
    }

    #[test]
    fn pool_status_default_and_unmounted() {
        let tmp = TempDir::new("status");
        let st = pool_status(&tmp.0, None);
        assert_eq!(st.id, "default");
        assert!(st.total_bytes > 0);
        let d = def("fast", "mirror", &["sdb", "sdc"]);
        let st = pool_status(&tmp.0, Some(&d));
        assert_eq!(st.id, "fast");
        assert!(!st.mounted);
        assert_eq!(st.total_bytes, 0);
        assert!(st.health.contains("未マウント"), "{}", st.health);
    }

    #[test]
    fn pool_disk_blocked_small_disk() {
        let info = PoolDiskInfo {
            name: "yadopool-nonexistent0".into(),
            model: String::new(),
            serial: String::new(),
            size_bytes: 128 * 1024 * 1024,
            removable: false,
            is_boot: false,
            logical_block_size: 512,
            blocked: None,
        };
        let reason = pool_disk_blocked(&info).unwrap();
        assert!(reason.contains("容量不足"), "{reason}");
        // 256 MiB exactly passes the size gate (then fails on
        // existence, which is a different reason).
        let info = PoolDiskInfo {
            size_bytes: MIN_POOL_DISK_BYTES,
            ..info
        };
        let reason = pool_disk_blocked(&info).unwrap();
        assert!(!reason.contains("容量不足"), "{reason}");
    }

    #[test]
    fn btrfs_superblock_label_parse() {
        let mut sb = vec![0u8; 1024];
        sb[0x40..0x48].copy_from_slice(b"_BHRfS_M");
        sb[0x12b..0x12b + 13].copy_from_slice(b"YADOPOOL-fast");
        assert_eq!(
            parse_btrfs_superblock(&sb).as_deref(),
            Some("YADOPOOL-fast")
        );
        sb[0x40] = b'X';
        assert_eq!(parse_btrfs_superblock(&sb), None);
        assert_eq!(parse_btrfs_superblock(&[0u8; 16]), None);
    }

    #[test]
    fn mounts_parse_unescapes() {
        let mounts = parse_mounts(
            "/dev/sda2 /data ext4 rw 0 0\n/dev/sdb /data/pools/my\\040pool btrfs rw,noatime 0 0\ntmpfs /run tmpfs rw 0 0\n",
        );
        assert_eq!(mounts.len(), 3);
        assert_eq!(mounts[1].target, "/data/pools/my pool");
        assert_eq!(mounts[1].fstype, "btrfs");
    }

    #[test]
    fn device_stats_parse() {
        assert!(
            parse_device_stats("[/dev/sdb].write_io_errs 0\n[/dev/sdb].read_io_errs 0\n")
                .is_empty()
        );
        let bad = parse_device_stats("[/dev/sdb].write_io_errs 3\n[/dev/sdc].corruption_errs 1\n");
        assert_eq!(bad.len(), 2);
    }
}
