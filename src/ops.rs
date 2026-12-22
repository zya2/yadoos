//! Operations layer (v0.5.0): config history, API tokens,
//! host alerts (capacity / temperature / SMART), Prometheus
//! metrics, Wake-on-LAN listener, watchdog monitor, scheduled
//! backups and the virtio-win driver ISO download helper.
//!
//! Everything here is std-only plus sha2/rustls already in the
//! tree. State lives under the data partition:
//!   config-history/<unix>-<seq>.conf (+ .meta sidecar)
//!   api-tokens.conf   (hashed tokens only, never plaintext)

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::settings;
use crate::state;
use crate::vm;

// ------------------------------------------------------------ helpers ----

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{} を開けません: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 256 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("{} 読み取り失敗: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)) {
        Ok(()) => buf.iter().map(|b| format!("{b:02x}")).collect(),
        Err(_) => String::new(),
    }
}

/// Constant-time-ish comparison for token hashes.
fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ----------------------------------------------------- config history ----

pub const HISTORY_KEEP: usize = 50;

#[derive(Clone, Debug)]
pub struct HistoryEntry {
    pub name: String, // file stem, e.g. "1797431760-0000000007"
    pub unix: i64,
    pub seq: u64,
    pub source: String,
    pub added: usize,
    pub removed: usize,
    pub bytes: u64,
}

fn history_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("config-history")
}

/// Line-multiset diff summary + unified-ish diff text.
pub fn diff_lines(old: &str, new: &str) -> (usize, usize, String) {
    let mut counts: HashMap<&str, i64> = HashMap::new();
    for line in old.lines() {
        *counts.entry(line).or_default() += 1;
    }
    for line in new.lines() {
        *counts.entry(line).or_default() -= 1;
    }
    let mut added = 0usize;
    let mut removed = 0usize;
    let mut out = String::new();
    for line in old.lines() {
        if counts.get(line).copied().unwrap_or(0) > 0 {
            *counts.get_mut(line).unwrap() -= 1;
            removed += 1;
            if out.len() < 64 * 1024 {
                out.push_str(&format!("- {line}\n"));
            }
        }
    }
    let mut counts2: HashMap<&str, i64> = HashMap::new();
    for line in new.lines() {
        *counts2.entry(line).or_default() += 1;
    }
    for line in old.lines() {
        *counts2.entry(line).or_default() -= 1;
    }
    for line in new.lines() {
        if counts2.get(line).copied().unwrap_or(0) > 0 {
            *counts2.get_mut(line).unwrap() -= 1;
            added += 1;
            if out.len() < 64 * 1024 {
                out.push_str(&format!("+ {line}\n"));
            }
        }
    }
    (added, removed, out)
}

fn history_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Write via tmp + rename + sync so a power cut never leaves a
/// torn history entry.
fn write_atomic_sync(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        if let Ok(d) = std::fs::File::open(parent) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Next persisted monotonic history sequence. Ordering/pruning
/// follow this, not the wall clock (audit A-M12: clock changes
/// broke name ordering, and the in-process counter restarted).
fn next_history_seq(dir: &Path) -> u64 {
    let seq_path = dir.join(".seq");
    let current: u64 = std::fs::read_to_string(&seq_path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    // Also consider existing entries (pre-v0.5.4 names have small
    // seqs; the persisted counter takes over from the max).
    let max_existing = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let stem = name.strip_suffix(".meta")?;
                    let meta = std::fs::read_to_string(dir.join(&name)).ok()?;
                    let _ = stem;
                    meta.lines()
                        .find_map(|l| l.strip_prefix("seq="))
                        .and_then(|v| v.parse().ok())
                })
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    let next = current.max(max_existing) + 1;
    let _ = write_atomic_sync(&seq_path, format!("{next}\n").as_bytes());
    next
}

/// Snapshot the previous config into history. Called from
/// vm::save_config after a successful save; failures are logged,
/// never fatal to the save.
pub fn record_config_history(data_dir: &Path, prev: &str, new: &str, source: &str) {
    let _guard = history_lock().lock().unwrap();
    let dir = history_dir(data_dir);
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    // Avoid recording the same content twice in a row.
    if let Some(latest) = list_history(data_dir).first() {
        if let Ok(text) = std::fs::read_to_string(dir.join(format!("{}.conf", latest.name))) {
            if text == prev {
                return;
            }
        }
    }
    let seq = next_history_seq(&dir);
    let name = format!("{}-{:010}", state::unix_now(), seq);
    let (added, removed, _) = diff_lines(prev, new);
    let conf_path = dir.join(format!("{name}.conf"));
    if write_atomic_sync(&conf_path, prev.as_bytes()).is_err() {
        return;
    }
    let meta = format!(
        "source={}\nadded={added}\nremoved={removed}\nseq={seq}\n",
        source.replace(['\n', '='], " ")
    );
    let _ = write_atomic_sync(&dir.join(format!("{name}.meta")), meta.as_bytes());
    // Prune to HISTORY_KEEP newest (by sequence).
    let entries = list_history(data_dir);
    for old in entries.iter().skip(HISTORY_KEEP) {
        let _ = std::fs::remove_file(dir.join(format!("{}.conf", old.name)));
        let _ = std::fs::remove_file(dir.join(format!("{}.meta", old.name)));
    }
}

pub fn list_history(data_dir: &Path) -> Vec<HistoryEntry> {
    let dir = history_dir(data_dir);
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            let Some(stem) = fname.strip_suffix(".conf") else {
                continue;
            };
            let unix: i64 = stem
                .split('-')
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let meta = std::fs::read_to_string(dir.join(format!("{stem}.meta")))
                .unwrap_or_default();
            let get = |k: &str| {
                meta.lines()
                    .find_map(|l| l.strip_prefix(&format!("{k}=")))
                    .unwrap_or("")
                    .to_string()
            };
            out.push(HistoryEntry {
                name: stem.to_string(),
                unix,
                seq: get("seq").parse().unwrap_or_else(|_| {
                    stem.split('-')
                        .nth(1)
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0)
                }),
                source: {
                    let s = get("source");
                    if s.is_empty() {
                        "system".into()
                    } else {
                        s
                    }
                },
                added: get("added").parse().unwrap_or(0),
                removed: get("removed").parse().unwrap_or(0),
                bytes: entry.metadata().map(|m| m.len()).unwrap_or(0),
            });
        }
    }
    // Newest first by monotonic sequence; name breaks ties for
    // pre-v0.5.4 entries without a seq in meta.
    out.sort_by(|a, b| b.seq.cmp(&a.seq).then(b.name.cmp(&a.name)));
    out
}

pub fn valid_history_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && name
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-')
}

pub fn history_text(data_dir: &Path, name: &str) -> Result<String, String> {
    if !valid_history_name(name) {
        return Err("履歴名が不正です".into());
    }
    std::fs::read_to_string(history_dir(data_dir).join(format!("{name}.conf")))
        .map_err(|e| format!("履歴 {name} を読めません: {e}"))
}

/// Latest history entry that parses cleanly (boot fallback).
pub fn latest_good_history(data_dir: &Path) -> Option<(String, vm::Config)> {
    for entry in list_history(data_dir) {
        if let Ok(text) = history_text(data_dir, &entry.name) {
            let report = vm::parse_config_report(&text);
            if report.errors.is_empty() {
                return Some((entry.name, report.config));
            }
        }
    }
    None
}

/// Restore a history entry as the live config. Refuses when the
/// restore would change a running VM's definition or host
/// bridges (those need a stop/reboot to apply safely); the
/// restore itself is recorded in history by save_config.
pub fn restore_history(name: &str) -> Result<String, String> {
    // Maintenance claim like import_config (audit A-H4): without
    // it, a concurrent edit/start could be lost under the stale
    // snapshot, and the running/bridge checks below raced.
    let _maintenance = vm::claim_maintenance("config-history-restore")?;
    let data_dir = vm::data_dir();
    let text = history_text(&data_dir, name)?;
    let report = vm::parse_config_report(&text);
    if !report.errors.is_empty() {
        return Err(format!(
            "履歴 {name} は破損しています: {}",
            report.errors.join(" / ")
        ));
    }
    let cfg = report.config;
    settings::validate(&cfg.host)?;
    for def in &cfg.vms {
        vm::validate_vm(def, &cfg, Some(def.id))?;
    }
    let current = vm::config_snapshot();
    if cfg.host.bridges != current.host.bridges && vm::statuses().iter().any(|s| s.running) {
        return Err(
            "ブリッジ設定が変わる履歴は、稼働中のVMがあると復元できません（全て停止してください）"
                .into(),
        );
    }
    for st in vm::statuses().iter().filter(|s| s.running) {
        let before = current.vms.iter().find(|v| v.id == st.def.id);
        let after = cfg.vms.iter().find(|v| v.id == st.def.id);
        if before != after {
            return Err(format!(
                "稼働中のVM {} の定義が変わるため復元できません（停止してから復元してください）",
                st.def.id
            ));
        }
    }
    let host = cfg.host.clone();
    vm::set_config_source("restore");
    let result = vm::save_config_mutated(|live| {
        *live = cfg;
        Ok(())
    });
    vm::set_config_source("");
    result?;
    settings::adopt(host.clone());
    crate::sys::set_hostname(&host.hostname);
    state::log_line(format!("[config] 履歴 {name} を復元しました"));
    Ok(format!(
        "設定履歴 {name}（{}）を復元しました（ブリッジ/ポート変更は再起動後に適用）",
        state::fmt_jst(
            name.split('-')
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0)
        )
    ))
}

// ---------------------------------------------------------- API tokens ----

#[derive(Clone, Debug)]
pub struct ApiToken {
    pub id: String,
    pub name: String,
    pub scope: String, // "read" | "rw"
    pub created: i64,
    pub last_used: i64,
}

fn tokens_path(data_dir: &Path) -> PathBuf {
    data_dir.join("api-tokens.conf")
}

struct StoredToken {
    meta: ApiToken,
    hash: String,
}

fn load_tokens(data_dir: &Path) -> Vec<StoredToken> {
    let text = std::fs::read_to_string(tokens_path(data_dir)).unwrap_or_default();
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('|').collect();
        if f.len() != 6 {
            continue;
        }
        out.push(StoredToken {
            meta: ApiToken {
                id: f[0].to_string(),
                name: f[1].to_string(),
                scope: f[2].to_string(),
                created: f[4].parse().unwrap_or(0),
                last_used: f[5].parse().unwrap_or(0),
            },
            hash: f[3].to_string(),
        });
    }
    out
}

fn save_tokens(data_dir: &Path, tokens: &[StoredToken]) -> Result<(), String> {
    let mut text = String::new();
    for t in tokens {
        text.push_str(&format!(
            "{}|{}|{}|{}|{}|{}\n",
            t.meta.id, t.meta.name, t.meta.scope, t.hash, t.meta.created, t.meta.last_used
        ));
    }
    let tmp = vm::unique_tmp_path(data_dir, "api-tokens");
    std::fs::write(&tmp, text).map_err(|e| format!("トークン保存失敗: {e}"))?;
    std::fs::rename(&tmp, tokens_path(data_dir))
        .map_err(|e| format!("トークン保存失敗: {e}"))?;
    crate::sys::sync_disks();
    Ok(())
}

/// Serializes every token-file load-modify-save (audit A-H5:
/// without it, a verify updating last_used could resurrect a
/// token revoked concurrently, and vice versa).
fn tokens_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

pub fn list_tokens() -> Vec<ApiToken> {
    let _guard = tokens_lock().lock().unwrap();
    load_tokens(&vm::data_dir())
        .into_iter()
        .map(|t| t.meta)
        .collect()
}

/// Create a token; returns (id, plaintext shown exactly once).
pub fn create_token(name: &str, scope: &str) -> Result<(String, String), String> {
    create_token_in(&vm::data_dir(), name, scope)
}

fn create_token_in(data_dir: &Path, name: &str, scope: &str) -> Result<(String, String), String> {
    let _guard = tokens_lock().lock().unwrap();
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > 48
        || name.chars().any(|c| c.is_control() || c == '|')
    {
        return Err("トークン名は48文字以内の1行にしてください（| 不可）".into());
    }
    if !matches!(scope, "read" | "rw") {
        return Err("スコープは read / rw のどちらかです".into());
    }
    let secret = random_hex(32);
    if secret.is_empty() {
        return Err("乱数生成に失敗しました".into());
    }
    let mut tokens = load_tokens(data_dir);
    if tokens.len() >= 32 {
        return Err("APIトークンは32個までです".into());
    }
    // Unique ID (regenerate on collision; empty = RNG failure).
    let mut id = String::new();
    for _ in 0..16 {
        let candidate = random_hex(4);
        if !candidate.is_empty() && !tokens.iter().any(|t| t.meta.id == candidate) {
            id = candidate;
            break;
        }
    }
    if id.is_empty() {
        return Err("乱数生成に失敗しました".into());
    }
    tokens.push(StoredToken {
        meta: ApiToken {
            id: id.clone(),
            name: name.to_string(),
            scope: scope.to_string(),
            created: state::unix_now(),
            last_used: 0,
        },
        hash: sha256_hex(secret.as_bytes()),
    });
    save_tokens(data_dir, &tokens)?;
    state::log_line(format!("[api] token created: {name} ({scope})"));
    Ok((id, format!("yado_{secret}")))
}

pub fn revoke_token(id: &str) -> Result<String, String> {
    revoke_token_in(&vm::data_dir(), id)
}

fn revoke_token_in(data_dir: &Path, id: &str) -> Result<String, String> {
    let _guard = tokens_lock().lock().unwrap();
    let mut tokens = load_tokens(data_dir);
    let before = tokens.len();
    tokens.retain(|t| t.meta.id != id);
    if tokens.len() == before {
        return Err(format!("トークン {id} がありません"));
    }
    save_tokens(data_dir, &tokens)?;
    state::log_line(format!("[api] token revoked: {id}"));
    Ok(format!("APIトークン {id} を失効させました"))
}

/// Verify a Bearer token; returns its scope. Updates last_used
/// at most once a minute per token to avoid write churn.
pub fn verify_token(presented: &str) -> Option<String> {
    let secret = presented.strip_prefix("yado_")?;
    if secret.len() != 64 || !secret.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    verify_token_in(&vm::data_dir(), presented)
}

fn verify_token_in(data_dir: &Path, presented: &str) -> Option<String> {
    let secret = presented.strip_prefix("yado_")?;
    if secret.len() != 64 || !secret.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let hash = sha256_hex(secret.as_bytes());
    // Hold the lock across load/check/last_used-save so a
    // concurrent revoke cannot be undone by our save.
    let _guard = tokens_lock().lock().unwrap();
    let mut tokens = load_tokens(data_dir);
    let pos = tokens.iter().position(|t| ct_eq(&t.hash, &hash))?;
    let scope = tokens[pos].meta.scope.clone();
    let now = state::unix_now();
    if now - tokens[pos].meta.last_used > 60 {
        tokens[pos].meta.last_used = now;
        let _ = save_tokens(data_dir, &tokens);
    }
    Some(scope)
}

// ------------------------------------------------- alerts / SMART / temp ----

#[derive(Clone, Debug)]
pub struct Alert {
    pub level: String, // "warn" | "crit"
    pub message: String,
}

#[derive(Clone, Debug, Default)]
pub struct SmartDisk {
    pub device: String,
    pub model: String,
    pub health: String, // "PASSED" | "FAILED" | "不明（理由）"
    pub temp_c: Option<i64>,
    pub power_on_hours: Option<u64>,
    pub reallocated: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct HostHealth {
    pub temps: Vec<(String, f64)>, // (sensor, °C)
    pub smart: Vec<SmartDisk>,
    pub smart_note: String,
    pub alerts: Vec<Alert>,
}

fn read_temps() -> Vec<(String, f64)> {
    let mut out = Vec::new();
    // hwmon
    if let Ok(entries) = std::fs::read_dir("/sys/class/hwmon") {
        for entry in entries.flatten() {
            let base = entry.path();
            let chip = std::fs::read_to_string(base.join("name"))
                .unwrap_or_default()
                .trim()
                .to_string();
            if let Ok(files) = std::fs::read_dir(&base) {
                for f in files.flatten() {
                    let fname = f.file_name().to_string_lossy().into_owned();
                    if fname.starts_with("temp") && fname.ends_with("_input") {
                        if let Ok(v) = std::fs::read_to_string(f.path()) {
                            if let Ok(milli) = v.trim().parse::<f64>() {
                                let label = std::fs::read_to_string(
                                    base.join(fname.replace("_input", "_label")),
                                )
                                .unwrap_or_default()
                                .trim()
                                .to_string();
                                out.push((
                                    if label.is_empty() {
                                        format!("{chip} {fname}")
                                    } else {
                                        format!("{chip} {label}")
                                    },
                                    milli / 1000.0,
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    // thermal zones (nested/ARM-style)
    if let Ok(entries) = std::fs::read_dir("/sys/class/thermal") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("thermal_zone") {
                if let Ok(v) = std::fs::read_to_string(entry.path().join("temp")) {
                    if let Ok(milli) = v.trim().parse::<f64>() {
                        if milli > 0.0 {
                            out.push((name, milli / 1000.0));
                        }
                    }
                }
            }
        }
    }
    out
}

fn smart_disks() -> (Vec<SmartDisk>, String) {
    let smartctl = ["/usr/sbin/smartctl", "/usr/bin/smartctl"]
        .iter()
        .map(Path::new)
        .find(|p| p.exists());
    let Some(smartctl) = smartctl else {
        return (
            Vec::new(),
            "smartctlが同梱されていないためSMARTは取得できません".into(),
        );
    };
    let mut disks = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/block") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("loop")
                || name.starts_with("ram")
                || name.starts_with("dm-")
                || name.starts_with("sr")
                || name.starts_with("zram")
                || name.starts_with("md")
            {
                continue;
            }
            let dev = format!("/dev/{name}");
            // smartctl exit code is a bitmask (bit3 = DISK
            // FAILING); the report is printed regardless. Capture
            // output on non-zero exit or FAILED disks vanish
            // (audit A-H6).
            let (exit_code, text) = vm::run_tool_timeout_output(
                smartctl,
                &["-H".into(), "-A".into(), "-i".into(), dev.clone()],
                Duration::from_secs(15),
            )
            .unwrap_or((-1, String::new()));
            if text.is_empty() && exit_code & 0x08 == 0 {
                continue;
            }
            let disk = parse_smart_output(&dev, &text, exit_code);
            disks.push(disk);
        }
    }
    let note = if disks.is_empty() {
        "SMART対象ディスクが見つかりません（仮想環境では取得できない場合があります）".into()
    } else {
        String::new()
    };
    (disks, note)
}

/// Parse smartctl -H -A -i output. `exit_code` bit3 (DISK
/// FAILING) forces health=FAILED even if the text is truncated.
fn parse_smart_output(dev: &str, text: &str, exit_code: i32) -> SmartDisk {
            let mut disk = SmartDisk {
                device: dev.to_string(),
                ..Default::default()
            };
            for line in text.lines() {
                let line = line.trim();
                if let Some(v) = line
                    .strip_prefix("Device Model:")
                    .or_else(|| line.strip_prefix("Model Number:"))
                {
                    disk.model = v.trim().to_string();
                }
                if line.contains("SMART overall-health") || line.contains("SMART Health Status") {
                    disk.health = if line.contains("PASSED") || line.contains("OK") {
                        "PASSED".into()
                    } else {
                        "FAILED".into()
                    };
                }
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 10 {
                    let raw: Option<u64> = cols[9].parse().ok();
                    match cols[1] {
                        "Temperature_Celsius" | "Airflow_Temperature_Cel" => {
                            disk.temp_c = raw.map(|v| (v & 0xff) as i64)
                        }
                        "Power_On_Hours" => disk.power_on_hours = raw,
                        "Reallocated_Sector_Ct" => disk.reallocated = raw,
                        _ => {}
                    }
                }
                if let Some(v) = line.strip_prefix("Temperature:") {
                    disk.temp_c = v
                        .split_whitespace()
                        .next()
                        .and_then(|n| n.parse().ok());
                }
            }
            if exit_code & 0x08 != 0 {
                disk.health = "FAILED".into();
            }
            if disk.health.is_empty() {
                disk.health = if text.contains("SMART support is: Unavailable")
                    || text.contains("Unknown USB bridge")
                    || text.contains("Unable to detect")
                {
                    "不明（このデバイスはSMART非対応/仮想ディスク）".into()
                } else {
                    "不明".into()
                };
            }
            disk
}

static HEALTH_CACHE: OnceLock<Mutex<(i64, HostHealth)>> = OnceLock::new();

/// Host health snapshot (cached 30s; SMART probing is slow).
/// Single-flight: concurrent callers wait for one computation
/// instead of stampeding smartctl (audit A-M11), and the cache
/// timestamp is the completion time, not the start.
pub fn host_health() -> HostHealth {
    static COMPUTE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    let cache = HEALTH_CACHE.get_or_init(|| Mutex::new((0, HostHealth::default())));
    let fresh = |cache: &Mutex<(i64, HostHealth)>| -> Option<HostHealth> {
        let guard = cache.lock().unwrap();
        if guard.0 != 0 && state::unix_now() - guard.0 < 30 {
            Some(guard.1.clone())
        } else {
            None
        }
    };
    if let Some(health) = fresh(cache) {
        return health;
    }
    let _compute = COMPUTE_LOCK.get_or_init(|| Mutex::new(())).lock().unwrap();
    if let Some(health) = fresh(cache) {
        return health;
    }
    let cfg = settings::get();
    let info = vm::host_info();
    let temps = read_temps();
    let (smart, smart_note) = smart_disks();
    let mut alerts = Vec::new();
    if info.data_total_bytes > 0 {
        let used_pct = 100.0 * (info.data_total_bytes - info.data_free_bytes) as f64
            / info.data_total_bytes as f64;
        if used_pct >= cfg.alert_disk_pct as f64 {
            alerts.push(Alert {
                level: if used_pct >= 97.0 { "crit" } else { "warn" }.into(),
                message: format!(
                    "データパーティション使用率 {used_pct:.0}%（閾値 {}%、空き {}）",
                    cfg.alert_disk_pct,
                    vm::fmt_bytes(info.data_free_bytes)
                ),
            });
        }
    }
    for (sensor, temp) in &temps {
        if *temp >= cfg.alert_temp_c as f64 {
            alerts.push(Alert {
                level: "warn".into(),
                message: format!("温度 {sensor}: {temp:.0}℃（閾値 {}℃）", cfg.alert_temp_c),
            });
        }
    }
    for disk in &smart {
        if disk.health == "FAILED" {
            alerts.push(Alert {
                level: "crit".into(),
                message: format!("SMART異常: {} ({})", disk.device, disk.model),
            });
        }
        if let Some(realloc) = disk.reallocated {
            if realloc > 0 {
                alerts.push(Alert {
                    level: "warn".into(),
                    message: format!(
                        "{}: 代替処理済みセクタ {realloc}（ディスク劣化の兆候）",
                        disk.device
                    ),
                });
            }
        }
        if let Some(temp) = disk.temp_c {
            if temp >= cfg.alert_temp_c as i64 {
                alerts.push(Alert {
                    level: "warn".into(),
                    message: format!("ディスク温度 {}: {temp}℃", disk.device),
                });
            }
        }
    }
    if let Some(degraded) = vm::config_degraded() {
        alerts.push(Alert {
            level: "crit".into(),
            message: degraded,
        });
    }
    let health = HostHealth {
        temps,
        smart,
        smart_note,
        alerts,
    };
    *cache.lock().unwrap() = (state::unix_now(), health.clone());
    health
}

// ------------------------------------------------------------ metrics ----

fn proc_stat_cpu() -> (u64, u64) {
    // (total jiffies, idle jiffies)
    let text = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("cpu ") {
            let v: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|n| n.parse().ok())
                .collect();
            if v.len() >= 5 {
                // guest/guest_nice (fields 9-10) are already
                // included in user/nice: summing all fields
                // double-counts guest time.
                return (v[..8.min(v.len())].iter().sum(), v[3] + v[4]);
            }
        }
    }
    (0, 0)
}

fn label_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Prometheus text exposition (real values only).
pub fn metrics_text() -> String {
    let info = vm::host_info();
    let health = host_health();
    let (cpu_total, cpu_idle) = proc_stat_cpu();
    let mut out = String::new();
    macro_rules! gauge {
        ($name:expr, $help:expr, $value:expr $(,)?) => {
            out.push_str(&format!(
                "# HELP {} {}\n# TYPE {} gauge\n{} {}\n",
                $name, $help, $name, $name, $value
            ))
        };
    }
    macro_rules! counter {
        ($name:expr, $help:expr, $value:expr $(,)?) => {
            out.push_str(&format!(
                "# HELP {} {}\n# TYPE {} counter\n{} {}\n",
                $name, $help, $name, $name, $value
            ))
        };
    }
    gauge!(
        "yadoos_uptime_seconds",
        "Host uptime",
        info.uptime_secs.to_string(),
    );
    gauge!(
        "yadoos_load1",
        "Load average 1m",
        format!("{:.2}", info.load1),
    );
    gauge!(
        "yadoos_cpu_count",
        "Host CPUs",
        info.cpu_count.to_string(),
    );
    counter!(
        "yadoos_cpu_jiffies_total",
        "CPU jiffies total",
        cpu_total.to_string(),
    );
    counter!(
        "yadoos_cpu_idle_jiffies_total",
        "CPU idle jiffies",
        cpu_idle.to_string(),
    );
    gauge!(
        "yadoos_memory_total_bytes",
        "Host memory total",
        (info.mem_total_mib * 1024 * 1024).to_string(),
    );
    gauge!(
        "yadoos_memory_available_bytes",
        "Host memory available",
        (info.mem_available_mib * 1024 * 1024).to_string(),
    );
    gauge!(
        "yadoos_data_total_bytes",
        "Data partition total",
        info.data_total_bytes.to_string(),
    );
    gauge!(
        "yadoos_data_free_bytes",
        "Data partition free",
        info.data_free_bytes.to_string(),
    );
    gauge!(
        "yadoos_alerts_active",
        "Active alerts",
        health.alerts.len().to_string(),
    );
    out.push_str(
        "# HELP yadoos_temperature_celsius Temperature\n# TYPE yadoos_temperature_celsius gauge\n",
    );
    let mut seen_sensors: HashMap<String, usize> = HashMap::new();
    for (sensor, temp) in &health.temps {
        // Dedupe identical sensor labels (duplicate series are
        // rejected by Prometheus).
        let count = seen_sensors.entry(sensor.clone()).or_default();
        *count += 1;
        let label = if *count > 1 {
            format!("{sensor} #{count}")
        } else {
            sensor.clone()
        };
        out.push_str(&format!(
            "yadoos_temperature_celsius{{sensor=\"{}\"}} {:.1}\n",
            label_escape(&label),
            temp
        ));
    }
    let backups = crate::backup::list_backups();
    gauge!(
        "yadoos_backups_total",
        "Stored backups",
        backups.len().to_string(),
    );
    gauge!(
        "yadoos_backups_bytes",
        "Stored backup bytes",
        backups.iter().map(|b| b.bytes).sum::<u64>().to_string(),
    );
    // Storage pools (v0.13.0).
    out.push_str("# HELP yadoos_pool_total_bytes Pool total bytes\n# TYPE yadoos_pool_total_bytes gauge\n");
    out.push_str("# HELP yadoos_pool_free_bytes Pool free bytes\n# TYPE yadoos_pool_free_bytes gauge\n");
    out.push_str("# HELP yadoos_pool_mounted Pool mounted (1/0)\n# TYPE yadoos_pool_mounted gauge\n");
    {
        let data = vm::data_dir();
        let settings = crate::settings::get();
        let mut pools = vec![crate::pool::pool_status(&data, None)];
        for pool in &settings.pools {
            pools.push(crate::pool::pool_status(&data, Some(pool)));
        }
        for st in pools {
            let labels = format!(
                "id=\"{}\",name=\"{}\",kind=\"{}\"",
                label_escape(&st.id),
                label_escape(&st.name),
                label_escape(&st.kind)
            );
            out.push_str(&format!(
                "yadoos_pool_total_bytes{{{labels}}} {}\n",
                st.total_bytes
            ));
            out.push_str(&format!(
                "yadoos_pool_free_bytes{{{labels}}} {}\n",
                st.free_bytes
            ));
            out.push_str(&format!(
                "yadoos_pool_mounted{{{labels}}} {}\n",
                if st.mounted { 1 } else { 0 }
            ));
        }
    }
    out.push_str("# HELP yadoos_vm_running VM running (1/0)\n# TYPE yadoos_vm_running gauge\n");
    out.push_str("# HELP yadoos_vm_vcpu VM vCPUs\n# TYPE yadoos_vm_vcpu gauge\n");
    out.push_str("# HELP yadoos_vm_ram_bytes VM RAM\n# TYPE yadoos_vm_ram_bytes gauge\n");
    out.push_str("# HELP yadoos_vm_disk_actual_bytes VM disk actual bytes\n# TYPE yadoos_vm_disk_actual_bytes gauge\n");
    out.push_str("# HELP yadoos_vm_watchdog_restarts_total Watchdog restarts\n# TYPE yadoos_vm_watchdog_restarts_total counter\n");
    out.push_str("# HELP yadoos_vm_watchdog_given_up Watchdog given up (1/0)\n# TYPE yadoos_vm_watchdog_given_up gauge\n");
    for st in vm::statuses() {
        let labels = format!(
            "id=\"{}\",name=\"{}\"",
            st.def.id,
            label_escape(&st.def.name)
        );
        out.push_str(&format!(
            "yadoos_vm_running{{{labels}}} {}\n",
            if st.running { 1 } else { 0 }
        ));
        out.push_str(&format!(
            "yadoos_vm_vcpu{{{labels}}} {}\n",
            st.def.vcpu
        ));
        out.push_str(&format!(
            "yadoos_vm_ram_bytes{{{labels}}} {}\n",
            st.def.ram_mib as u64 * 1024 * 1024
        ));
        out.push_str(&format!(
            "yadoos_vm_disk_actual_bytes{{{labels}}} {}\n",
            st.disk_actual_bytes
        ));
        let wd = vm::watchdog_state(st.def.id);
        out.push_str(&format!(
            "yadoos_vm_watchdog_restarts_total{{{labels}}} {}\n",
            wd.total_restarts
        ));
        out.push_str(&format!(
            "yadoos_vm_watchdog_given_up{{{labels}}} {}\n",
            if wd.given_up { 1 } else { 0 }
        ));
    }
    out
}

// ------------------------------------------------------- Wake-on-LAN ----

/// Parse a WoL magic packet; returns the target MAC.
pub fn parse_magic_packet(data: &[u8]) -> Option<[u8; 6]> {
    if data.len() < 102 || data[..6] != [0xff; 6] {
        return None;
    }
    let mac: [u8; 6] = data[6..12].try_into().ok()?;
    for i in 0..16 {
        if data[6 + i * 6..12 + i * 6] != mac {
            return None;
        }
    }
    Some(mac)
}

pub fn mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

static LAST_WOL: OnceLock<Mutex<HashMap<u32, i64>>> = OnceLock::new();

pub fn last_wol(id: u32) -> i64 {
    LAST_WOL
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap()
        .get(&id)
        .copied()
        .unwrap_or(0)
}

fn wol_listener(port: u16) {
    let sock = match std::net::UdpSocket::bind(("0.0.0.0", port)) {
        Ok(s) => s,
        Err(e) => {
            state::log_line(format!("[wol] UDP {port} bind失敗（WoL無効）: {e}"));
            return;
        }
    };
    state::log_line(format!("[wol] magic packet listener on UDP {port}"));
    let mut buf = [0u8; 2048];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf) else {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        };
        let Some(mac) = parse_magic_packet(&buf[..n]) else {
            continue;
        };
        let cfg = vm::config_snapshot();
        for def in cfg.vms.iter().filter(|v| v.wol) {
            let matched = (0..def.nics.len())
                .any(|i| mac_bytes(&def.mac_for(i)) == Some(mac));
            if !matched {
                continue;
            }
            // Rate-limit per VM: a magic-packet flood must not
            // spawn a thread + log line per packet (audit A-M10).
            {
                let now = state::unix_now();
                let mut last = LAST_WOL
                    .get_or_init(|| Mutex::new(HashMap::new()))
                    .lock()
                    .unwrap();
                if now - last.get(&def.id).copied().unwrap_or(0) < 10 {
                    continue;
                }
                last.insert(def.id, now);
            }
            if vm::is_running(def.id) {
                state::log_line(format!(
                    "[wol] VM {} は既に稼働中（from {peer}）",
                    def.id
                ));
            } else {
                state::log_line(format!(
                    "[wol] VM {} を起動します（magic packet from {peer}）",
                    def.id
                ));
                let id = def.id;
                std::thread::spawn(move || match vm::start_vm(id) {
                    Ok(msg) => state::log_line(format!("[wol] {msg}")),
                    Err(e) => state::log_line(format!("[wol] VM {id} 起動失敗: {e}")),
                });
            }
        }
    }
}

// ---------------------------------------------------------- watchdog ----

/// True when /proc/<pid>/cmdline looks like this VM's QEMU
/// (executable + its QMP socket path).
fn pid_is_vm_qemu(pid: u32, id: u32) -> bool {
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let text = String::from_utf8_lossy(&cmdline);
    text.contains("qemu-system") && text.contains(&format!("yadoos-vm{id}.qmp"))
}

/// Fire-and-forget notification (webhook/SMTP may block).
pub fn notify_async(kind: &str, level: &str, title: String, message: String) {
    let cfg = settings::get().notify;
    if !cfg.enabled {
        return;
    }
    let kind = kind.to_string();
    let level = level.to_string();
    std::thread::spawn(move || {
        let event = crate::ops2::NotifyEvent::new(&kind, &level, &title, &message);
        for r in crate::ops2::notify_gated(&cfg, &event) {
            state::log_line(format!(
                "[notify] {} {}: {}",
                r.channel,
                if r.ok { "送信" } else { "失敗" },
                r.detail
            ));
        }
    });
}

/// After a successful backup: external copy when configured.
pub fn after_backup_hook() {
    let cfg = settings::get().ext_backup;
    if !cfg.enabled || !cfg.after_backup {
        return;
    }
    std::thread::spawn(move || match crate::ops2::run_ext_backup(&cfg, None) {
        Ok(report) => {
            let msg = report.summary();
            state::log_line(format!("[ext-backup] {msg}"));
            if report.errors.is_empty() {
                notify_async("backup_ok", "info", "外部バックアップ完了".into(), msg);
            } else {
                notify_async(
                    "backup_fail",
                    "warn",
                    "外部バックアップでエラー".into(),
                    format!("{msg} / {}", report.errors.join(" / ")),
                );
            }
        }
        Err(e) => {
            state::log_line(format!("[ext-backup] 外部バックアップ失敗: {e}"));
            notify_async(
                "backup_fail",
                "warn",
                "外部バックアップ失敗".into(),
                e,
            );
        }
    });
}

fn watchdog_monitor() {
    let mut last_health: HashMap<u32, i64> = HashMap::new();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let now = state::unix_now();
        // 1. QEMU exits.
        for (id, status, clean) in vm::take_exited() {
            let Some(def) = vm::get_vm(id) else { continue };
            if !def.watchdog {
                // Even without auto-restart, an abnormal exit is
                // worth a notification.
                if !clean && !vm::watchdog_state(id).intentional_stop {
                    notify_async(
                        "vm_crash",
                        "warn",
                        format!("VM {id} {} が異常終了しました", def.name),
                        format!("終了状態: {status}（ウォッチドッグ無効のため再起動しません）"),
                    );
                }
                continue;
            }
            let wd = vm::watchdog_state(id);
            if wd.intentional_stop {
                vm::watchdog_update(id, |w| {
                    w.next_retry_unix = 0;
                    w.health_fails = 0;
                });
                state::log_line(format!(
                    "[watchdog] VM {id} は意図的に停止されました（再起動しません）"
                ));
                continue;
            }
            if clean {
                // Clear any stale retry: a clean shutdown must
                // never be followed by a watchdog restart.
                vm::watchdog_update(id, |w| {
                    w.next_retry_unix = 0;
                    w.health_fails = 0;
                });
                state::log_line(format!(
                    "[watchdog] VM {id} は正常終了しました（{status}。ゲストシャットダウンとみなし再起動しません）"
                ));
                continue;
            }
            // Crash.
            if wd.retries >= def.watchdog_max_retries {
                vm::watchdog_update(id, |w| {
                    w.given_up = true;
                    w.last_crash_unix = now;
                    w.last_exit = status.clone();
                    w.next_retry_unix = 0;
                });
                state::log_line(format!(
                    "[watchdog] VM {id} クラッシュ（{status}）。最大再試行{}回に達したため諦めました（手動起動でリセット）",
                    def.watchdog_max_retries
                ));
                notify_async(
                    "vm_crash",
                    "crit",
                    format!("VM {id} {} がクラッシュし、再起動を諦めました", def.name),
                    format!(
                        "終了状態: {status}。最大再試行{}回に達しました。手動起動でリセットされます",
                        def.watchdog_max_retries
                    ),
                );
                continue;
            }
            let retry = wd.retries + 1;
            let backoff = (def.watchdog_backoff_secs as i64)
                .saturating_mul(1i64 << (retry - 1).min(6))
                .min(600)
                .max(1);
            vm::watchdog_update(id, |w| {
                w.retries = retry;
                w.last_crash_unix = now;
                w.last_exit = status.clone();
                w.next_retry_unix = now + backoff;
            });
            state::log_line(format!(
                "[watchdog] VM {id} クラッシュ（{status}）。{backoff}秒後に再起動します（{retry}/{}回目）",
                def.watchdog_max_retries
            ));
            notify_async(
                "vm_crash",
                "warn",
                format!("VM {id} {} がクラッシュしました", def.name),
                format!(
                    "終了状態: {status}。{backoff}秒後に再起動します（{retry}/{}回目）",
                    def.watchdog_max_retries
                ),
            );
        }
        // 2. Due retries + retry-window reset + health checks.
        for st in vm::statuses() {
            let def = &st.def;
            if !def.watchdog {
                continue;
            }
            let wd = vm::watchdog_state(def.id);
            if st.running {
                // Stable for 10 minutes: reset retry accounting.
                if wd.retries > 0 && wd.running_since > 0 && now - wd.running_since > 600 {
                    vm::watchdog_update(def.id, |w| w.retries = 0);
                    state::log_line(format!(
                        "[watchdog] VM {} は10分安定稼働したため再試行カウントをリセットしました",
                        def.id
                    ));
                }
                // Health check every 15s (after 60s grace).
                if def.watchdog_health != "process"
                    && wd.running_since > 0
                    && now - wd.running_since > 60
                    && now - last_health.get(&def.id).copied().unwrap_or(0) >= 15
                {
                    // A paused VM is not unhealthy: suppress the
                    // check (and any kill) while QMP says paused.
                    if vm::vm_qmp_status(def.id).as_deref() == Some("paused") {
                        if wd.health_fails > 0 {
                            vm::watchdog_update(def.id, |w| w.health_fails = 0);
                        }
                        continue;
                    }
                    last_health.insert(def.id, now);
                    let ok = match def.watchdog_health.as_str() {
                        "qmp" => vm::vm_qmp_status(def.id).is_some(),
                        "tcp" => {
                            let addr = std::net::SocketAddr::from((
                                [127, 0, 0, 1],
                                def.watchdog_health_port,
                            ));
                            std::net::TcpStream::connect_timeout(
                                &addr,
                                Duration::from_secs(3),
                            )
                            .is_ok()
                        }
                        _ => true,
                    };
                    if ok {
                        if wd.health_fails > 0 {
                            vm::watchdog_update(def.id, |w| w.health_fails = 0);
                        }
                    } else {
                        let fails = wd.health_fails + 1;
                        vm::watchdog_update(def.id, |w| w.health_fails = fails);
                        state::log_line(format!(
                            "[watchdog] VM {} ヘルスチェック失敗（{}、{fails}/3）",
                            def.id, def.watchdog_health
                        ));
                        if fails >= 3 {
                            state::log_line(format!(
                                "[watchdog] VM {} が応答しないため強制停止して再起動します",
                                def.id
                            ));
                            // Kill QEMU directly (not via force_stop,
                            // which marks intentional). The exit
                            // path above schedules the restart.
                            // Verify PID identity first: never
                            // SIGKILL a reused PID.
                            if let Some(pid) = st.pid {
                                if pid_is_vm_qemu(pid, def.id) {
                                    crate::sys::kill_pid(pid, 9);
                                } else {
                                    state::log_line(format!(
                                        "[watchdog] VM {} のpid {pid} はQEMUではないためkillしません",
                                        def.id
                                    ));
                                }
                            }
                            vm::watchdog_update(def.id, |w| w.health_fails = 0);
                        }
                    }
                }
            } else if wd.next_retry_unix > 0 && now >= wd.next_retry_unix && !wd.intentional_stop {
                vm::watchdog_update(def.id, |w| {
                    w.next_retry_unix = 0;
                });
                state::log_line(format!("[watchdog] VM {} を再起動します", def.id));
                let id = def.id;
                std::thread::spawn(move || match vm::start_vm_watchdog(id) {
                    Ok(msg) => {
                        // Count only restarts that actually spawned.
                        vm::watchdog_update(id, |w| w.total_restarts += 1);
                        state::log_line(format!("[watchdog] {msg}"));
                    }
                    Err(e) => {
                        state::log_line(format!("[watchdog] VM {id} 再起動失敗: {e}"));
                        notify_async(
                            "vm_crash",
                            "warn",
                            format!("VM {id} の再起動に失敗しました"),
                            e.clone(),
                        );
                        // Treat start failure like a crash for
                        // backoff purposes.
                        let def = vm::get_vm(id);
                        let wd = vm::watchdog_state(id);
                        if let Some(def) = def {
                            if wd.retries >= def.watchdog_max_retries {
                                vm::watchdog_update(id, |w| w.given_up = true);
                            } else {
                                let retry = wd.retries + 1;
                                let backoff = (def.watchdog_backoff_secs as i64)
                                    .saturating_mul(1i64 << (retry - 1).min(6))
                                    .min(600)
                                    .max(1);
                                vm::watchdog_update(id, |w| {
                                    w.retries = retry;
                                    w.next_retry_unix = state::unix_now() + backoff;
                                });
                            }
                        }
                    }
                });
            }
        }
    }
}

// ------------------------------------------- alerts + scheduled backup ----

fn alert_and_schedule_loop() {
    let mut last_alerts: Vec<String> = Vec::new();
    // Persisted so a reboot does not re-run (or, with catch-up
    // below, miss) today's scheduled backup.
    let last_day_path = vm::data_dir().join("last-scheduled-backup.txt");
    let mut last_backup_day = std::fs::read_to_string(&last_day_path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    loop {
        std::thread::sleep(Duration::from_secs(30));
        let health = host_health();
        let current: Vec<String> = health
            .alerts
            .iter()
            .map(|a| format!("[{}] {}", a.level, a.message))
            .collect();
        for alert in &current {
            if !last_alerts.contains(alert) {
                state::log_line(format!("[alert] {alert}"));
                // Title carries the text: cooldown keys on
                // kind+title, so distinct alerts stay distinct.
                let level = if alert.starts_with("[crit") {
                    "crit"
                } else if alert.starts_with("[warn") {
                    "warn"
                } else {
                    "info"
                };
                notify_async("alert", level, alert.clone(), alert.clone());
            }
        }
        last_alerts = current;
        // Scheduled daily backup (JST HH:MM, all VMs).
        let schedule = settings::get().backup_schedule;
        if crate::settings::valid_hhmm(&schedule) {
            let jst = state::fmt_jst(state::unix_now());
            let (day, time) = jst.split_at(10);
            let hhmm = &time[1..6];
            // Catch-up: if the exact minute was missed (busy,
            // reboot, clock step), run once later the same day.
            if hhmm >= schedule.as_str() && last_backup_day != day {
                last_backup_day = day.to_string();
                let _ = std::fs::write(&last_day_path, format!("{day}\n"));
                state::log_line("[backup] スケジュールバックアップを開始します（全VM）");
                std::thread::spawn(|| match crate::backup::backup_all("schedule") {
                    Ok(msg) => {
                        state::log_line(format!("[backup] {msg}"));
                        notify_async(
                            "backup_ok",
                            "info",
                            "スケジュールバックアップ完了".into(),
                            msg,
                        );
                    }
                    Err(e) => {
                        state::log_line(format!("[backup] スケジュール失敗: {e}"));
                        notify_async(
                            "backup_fail",
                            "warn",
                            "スケジュールバックアップ失敗".into(),
                            e,
                        );
                    }
                });
            }
        }
    }
}

// ------------------------------------------------- virtio-win download ----

pub const VIRTIO_WIN_URL: &str =
    "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso";

/// Download the official virtio-win driver ISO into the media
/// library (never bundled: licensing stays with the upstream).
/// Follows redirects, verifies TLS against webpki roots,
/// streams to tmp/, reports size + SHA-256.
pub fn download_virtio_win() -> Result<String, String> {
    // Single-flight (audit A-M9): double-clicks must not race
    // two downloads into the same destination.
    let _guard = vm::claim_key("virtio-win")?;
    let data_dir = vm::data_dir();
    let dest = data_dir.join("iso").join("virtio-win.iso");
    if dest.exists() {
        // Re-fetch when the existing file is invalid/truncated
        // instead of trusting its mere existence.
        match vm::validate_uploaded_image(&dest, "virtio-win.iso") {
            Ok(_) => {
                let sha = sha256_file(&dest)?;
                return Ok(format!(
                    "virtio-win.iso は既にあります（SHA-256: {sha}）。CD/DVDに装着して使ってください"
                ));
            }
            Err(e) => {
                state::log_line(format!(
                    "[media] 既存virtio-win.isoが不正なため再取得します: {e}"
                ));
                let _ = std::fs::remove_file(&dest);
            }
        }
    }
    // Free-space precheck (ISO is ~700MiB; cap 2GiB).
    let free = vm::data_free_bytes();
    if free > 0 && free < 1024 * 1024 * 1024 {
        return Err(format!(
            "空き容量不足です（virtio-win ISOに約700MiB必要、空き {}）",
            vm::fmt_bytes(free)
        ));
    }
    let tmp = vm::unique_tmp_path(&data_dir.join("tmp"), "virtio-win");
    // Retry transient network failures: re-downloading from
    // scratch is cheap compared to failing a 700MB fetch on
    // one stalled connection.
    let mut result = https_download(VIRTIO_WIN_URL, &tmp, 2 * 1024 * 1024 * 1024);
    for attempt in 2..=3 {
        if result.is_ok() {
            break;
        }
        state::log_line(format!(
            "[media] virtio-win download attempt {} failed, retrying: {}",
            attempt - 1,
            result.as_ref().unwrap_err()
        ));
        let _ = std::fs::remove_file(&tmp);
        std::thread::sleep(Duration::from_secs(5));
        result = https_download(VIRTIO_WIN_URL, &tmp, 2 * 1024 * 1024 * 1024);
    }
    let bytes = match result {
        Ok(n) => n,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!(
                "virtio-win ISOのダウンロード失敗: {e}（公式URL: {VIRTIO_WIN_URL}。手動でダウンロードしてイメージからアップロードもできます）"
            ));
        }
    };
    if let Err(e) = vm::validate_uploaded_image(&tmp, "virtio-win.iso") {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    let sha = match sha256_file(&tmp) {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    };
    if let Err(e) = std::fs::rename(&tmp, &dest)
        .or_else(|_| std::fs::copy(&tmp, &dest).map(|_| ()))
    {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("virtio-win.iso 保存失敗: {e}"));
    }
    let _ = std::fs::remove_file(&tmp);
    crate::sys::sync_disks();
    state::log_line(format!(
        "[media] virtio-win.iso downloaded ({bytes} bytes, sha256 {sha})"
    ));
    Ok(format!(
        "virtio-win.iso をダウンロードしました（{}、SHA-256: {sha}）。Windows VMのCD/DVDに装着してください",
        vm::fmt_bytes(bytes)
    ))
}

/// Resolve a redirect Location against the current host.
/// fedorapeople.org answers the stable-virtio URL with a 301 to
/// an http:// archive URL (verified 2026-12-20); downgrading to
/// plain HTTP would drop TLS verification of a driver ISO, so
/// http:// targets are upgraded to https:// on the same
/// host/path (the server serves the same tree over HTTPS).
fn resolve_redirect(host: &str, port: u16, location: &str) -> Result<String, String> {
    if location.starts_with("https://") {
        Ok(location.to_string())
    } else if let Some(rest) = location.strip_prefix("http://") {
        Ok(format!("https://{rest}"))
    } else if let Some(rest) = location.strip_prefix("//") {
        Ok(format!("https://{rest}"))
    } else if location.starts_with('/') {
        if port == 443 {
            Ok(format!("https://{host}{location}"))
        } else {
            Ok(format!("https://{host}:{port}{location}"))
        }
    } else {
        Err(format!("不正なリダイレクト: {location}"))
    }
}

/// Parse an http:// proxy URL from the environment
/// (HTTPS_PROXY/https_proxy/ALL_PROXY/all_proxy). Returns
/// (host, port, Option<Proxy-Authorization value>). Userinfo
/// is turned into a Basic header for the CONNECT request and
/// never logged.
fn parse_proxy_url(
    value: &str,
) -> Result<Option<(String, u16, Option<String>)>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let rest = value
        .strip_prefix("http://")
        .ok_or_else(|| "プロキシURLは http:// のみ対応です".to_string())?;
    let authority_full = rest.split('/').next().unwrap_or("");
    let (auth, authority) = match authority_full.rsplit_once('@') {
        Some((userinfo, authority)) => {
            if userinfo.is_empty() {
                return Err("プロキシ認証情報が不正です".into());
            }
            (
                Some(format!("Basic {}", base64_encode(userinfo.as_bytes()))),
                authority,
            )
        }
        None => (None, authority_full),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h.to_string(), p.parse().map_err(|_| "プロキシポートが不正です")?)
        }
        _ => (authority.to_string(), 3128),
    };
    if host.is_empty() || host.contains(' ') {
        return Err(format!("プロキシホストが不正です: {host}"));
    }
    Ok(Some((host, port, auth)))
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn proxy_from_env() -> Result<Option<(String, u16, Option<String>)>, String> {
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        if let Ok(value) = std::env::var(key) {
            if let Some(proxy) = parse_proxy_url(&value)? {
                return Ok(Some(proxy));
            }
        }
    }
    Ok(None)
}

fn no_proxy_matches(host: &str) -> bool {
    for key in ["NO_PROXY", "no_proxy"] {
        if let Ok(value) = std::env::var(key) {
            for entry in value.split(',') {
                let entry = entry.trim().trim_start_matches('.');
                if entry == "*"
                    || host == entry
                    || host.ends_with(&format!(".{entry}"))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// TCP connection to host:port, via an HTTP CONNECT proxy when
/// one is configured in the environment (corporate/sandbox LANs
/// where direct egress is blocked). TLS still terminates at the
/// origin server and is verified against webpki roots, so the
/// proxy cannot substitute the downloaded ISO.
fn connect_https(host: &str, port: u16) -> Result<std::net::TcpStream, String> {
    use std::io::{Read as _, Write as _};
    let proxy = if no_proxy_matches(host) {
        None
    } else {
        proxy_from_env()?
    };
    let (connect_host, connect_port) = match &proxy {
        Some((ph, pp, _)) => (ph.as_str(), *pp),
        None => (host, port),
    };
    let addr = format!("{connect_host}:{connect_port}");
    let sock_addr = std::net::ToSocketAddrs::to_socket_addrs(&addr.as_str())
        .map_err(|e| format!("DNS解決失敗 {connect_host}: {e}"))?
        .next()
        .ok_or_else(|| format!("DNS解決失敗 {connect_host}"))?;
    let mut tcp = std::net::TcpStream::connect_timeout(&sock_addr, Duration::from_secs(20))
        .map_err(|e| format!("接続失敗 {connect_host}: {e}"))?;
    // Generous stall timeout: a 700MB ISO through a slow proxy
    // can take over a minute just for CONNECT+TLS (verified
    // against fedorapeople.org via a CONNECT proxy: the first
    // attempt died at a 60s read timeout during handshake).
    tcp.set_read_timeout(Some(Duration::from_secs(180))).ok();
    if let Some((_, _, auth)) = &proxy {
        let auth_header = match auth {
            Some(value) => format!("Proxy-Authorization: {value}\r\n"),
            None => String::new(),
        };
        let req = format!(
            "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth_header}Proxy-Connection: keep-alive\r\n\r\n"
        );
        tcp.write_all(req.as_bytes())
            .map_err(|e| format!("プロキシへのCONNECT送信失敗: {e}"))?;
        // Byte-at-a-time so no tunneled TLS bytes are swallowed.
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && head.len() < 64 * 1024 {
            let n = tcp
                .read(&mut byte)
                .map_err(|e| format!("プロキシ応答読み取り失敗: {e}"))?;
            if n == 0 {
                break;
            }
            head.push(byte[0]);
        }
        let head_text = String::from_utf8_lossy(&head);
        let status: u32 = head_text
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if status != 200 {
            return Err(format!(
                "プロキシCONNECT失敗（HTTP {status}、{host}:{port}）"
            ));
        }
    }
    Ok(tcp)
}

fn https_download(url: &str, dest: &Path, cap: u64) -> Result<u64, String> {
    let mut current = url.to_string();
    for _hop in 0..6 {
        let (host, port, path) = parse_https_url(&current)?;
        let tcp = connect_https(&host, port)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|e| format!("ホスト名が不正です: {e}"))?;
        let conn = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
            .map_err(|e| format!("TLS初期化失敗: {e}"))?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: YadoOS/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            state::VERSION
        );
        tls.write_all(req.as_bytes())
            .map_err(|e| format!("リクエスト送信失敗: {e}"))?;
        // Read headers.
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && head.len() < 64 * 1024 {
            let n = tls
                .read(&mut byte)
                .map_err(|e| format!("応答読み取り失敗: {e}"))?;
            if n == 0 {
                break;
            }
            head.push(byte[0]);
        }
        let head_text = String::from_utf8_lossy(&head).into_owned();
        let status: u32 = head_text
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if (300..400).contains(&status) {
            let location = head_text
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("location") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .ok_or("リダイレクト先がありません")?;
            current = resolve_redirect(&host, port, &location)?;
            continue;
        }
        if status != 200 {
            return Err(format!("HTTP {status}（{current}）"));
        }
        let chunked = head_text
            .to_lowercase()
            .contains("transfer-encoding: chunked");
        let content_length: Option<u64> = head_text.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse().ok()
            } else {
                None
            }
        });
        if let Some(cl) = content_length {
            if cl > cap {
                return Err(format!(
                    "ファイルが大きすぎます（{}、上限 {}）",
                    vm::fmt_bytes(cl),
                    vm::fmt_bytes(cap)
                ));
            }
            let free = vm::data_free_bytes();
            if free > 0 && cl + 256 * 1024 * 1024 > free {
                return Err(format!(
                    "空き容量不足です（必要 {}、空き {}）",
                    vm::fmt_bytes(cl),
                    vm::fmt_bytes(free)
                ));
            }
        }
        let mut file = std::fs::File::create(dest)
            .map_err(|e| format!("一時ファイル作成失敗: {e}"))?;
        let mut total: u64 = 0;
        if chunked {
            loop {
                // chunk-size line
                let mut line = String::new();
                let mut b = [0u8; 1];
                while !line.ends_with("\r\n") && line.len() < 64 {
                    if tls.read(&mut b).map_err(|e| e.to_string())? == 0 {
                        break;
                    }
                    line.push(b[0] as char);
                }
                let size = usize::from_str_radix(line.trim().split(';').next().unwrap_or("0"), 16)
                    .map_err(|_| "chunkサイズが不正です".to_string())?;
                if size == 0 {
                    break;
                }
                let mut remaining = size;
                let mut buf = [0u8; 64 * 1024];
                while remaining > 0 {
                    let want = remaining.min(buf.len());
                    let n = tls
                        .read(&mut buf[..want])
                        .map_err(|e| format!("ダウンロード失敗: {e}"))?;
                    if n == 0 {
                        return Err("ダウンロードが途中で切れました".into());
                    }
                    file.write_all(&buf[..n])
                        .map_err(|e| format!("書き込み失敗: {e}"))?;
                    total += n as u64;
                    if total > cap {
                        return Err("ファイルが大きすぎます".into());
                    }
                    remaining -= n;
                }
                // trailing CRLF
                let mut crlf = [0u8; 2];
                let _ = tls.read_exact(&mut crlf);
            }
        } else {
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = tls
                    .read(&mut buf)
                    .map_err(|e| format!("ダウンロード失敗: {e}"))?;
                if n == 0 {
                    break;
                }
                file.write_all(&buf[..n])
                    .map_err(|e| format!("書き込み失敗: {e}"))?;
                total += n as u64;
                if total > cap {
                    return Err("ファイルが大きすぎます".into());
                }
            }
        }
        file.sync_all().ok();
        if total == 0 {
            return Err("空のファイルを受信しました".into());
        }
        // Truncation check: a short body must not be installed
        // as a complete ISO.
        if let Some(cl) = content_length {
            if total != cl {
                return Err(format!(
                    "ダウンロードが途中で切れました（{total} / {cl} バイト）"
                ));
            }
        }
        return Ok(total);
    }
    Err("リダイレクトが多すぎます".into())
}

pub fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("HTTPS URLのみ対応です: {url}"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            (h.to_string(), p.parse().map_err(|_| "ポートが不正です")?)
        }
        _ => (authority.to_string(), 443),
    };
    if host.is_empty() || host.contains([' ', '@']) {
        return Err(format!("ホスト名が不正です: {host}"));
    }
    Ok((host, port, path))
}

// ------------------------------------------------------------ startup ----

/// Run a background loop forever: a panic is logged and the
/// loop restarted instead of silently dying (audit low A).
fn supervise(name: &'static str, f: fn()) {
    std::thread::spawn(move || loop {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        match result {
            Ok(()) => {
                // WoL bind failure returns normally; retry slowly
                // instead of hot-looping.
                state::log_line(format!(
                    "[ops] {name} が終了しました。60秒後に再開します"
                ));
                std::thread::sleep(Duration::from_secs(60));
            }
            Err(_) => {
                state::log_line(format!(
                    "[ops] {name} がパニックしました。5秒後に再開します"
                ));
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    });
}

pub fn spawn_background() {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return;
    }
    supervise("watchdog", watchdog_monitor);
    supervise("alert/schedule", alert_and_schedule_loop);
    supervise("wol9", || wol_listener(9));
    supervise("wol7", || wol_listener(7));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_packet_parse() {
        let mac = [0x52, 0x54, 0x00, 0x59, 0x41, 0x65];
        let mut pkt = vec![0xff; 6];
        for _ in 0..16 {
            pkt.extend_from_slice(&mac);
        }
        assert_eq!(parse_magic_packet(&pkt), Some(mac));
        pkt[20] ^= 1;
        assert_eq!(parse_magic_packet(&pkt), None);
        assert_eq!(parse_magic_packet(&[0xff; 50]), None);
        assert_eq!(mac_bytes("52:54:00:59:41:65"), Some(mac));
    }

    #[test]
    fn diff_summary() {
        let (added, removed, text) = diff_lines("a\nb\nc\n", "a\nx\nc\nd\n");
        assert_eq!((added, removed), (2, 1));
        assert!(text.contains("- b"));
        assert!(text.contains("+ x"));
    }

    #[test]
    fn https_url_parse() {
        assert_eq!(
            parse_https_url(VIRTIO_WIN_URL).unwrap().0,
            "fedorapeople.org"
        );
        // The official tree is groups/virt/... (groups/virtio/...
        // is a 404, verified by a real download attempt).
        assert!(
            VIRTIO_WIN_URL.contains("/groups/virt/virtio-win/"),
            "{VIRTIO_WIN_URL}"
        );
        assert!(parse_https_url("http://example.com/x").is_err());
        assert_eq!(
            parse_https_url("https://example.com:8443/a").unwrap(),
            ("example.com".into(), 8443, "/a".into())
        );
    }

    #[test]
    fn redirect_and_proxy_parse() {
        // fedorapeople stable-virtio 301s to an http:// archive
        // URL; it must be upgraded, not followed in cleartext
        // and not rejected.
        assert_eq!(
            resolve_redirect(
                "fedorapeople.org",
                443,
                "http://fedorapeople.org/groups/virt/virtio-win/direct-downloads/archive-virtio/virtio-win-0.1.302-1/virtio-win.iso",
            )
            .unwrap(),
            "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/archive-virtio/virtio-win-0.1.302-1/virtio-win.iso"
        );
        assert_eq!(
            resolve_redirect("example.com", 443, "/x.iso").unwrap(),
            "https://example.com/x.iso"
        );
        assert_eq!(
            resolve_redirect("example.com", 8443, "/x.iso").unwrap(),
            "https://example.com:8443/x.iso"
        );
        assert!(resolve_redirect("example.com", 443, "ftp://x/y").is_err());
        assert_eq!(
            parse_proxy_url("http://proxy.local:3128").unwrap(),
            Some(("proxy.local".into(), 3128, None))
        );
        assert_eq!(parse_proxy_url("").unwrap(), None);
        assert_eq!(
            parse_proxy_url("http://user:pass@proxy.local:3128").unwrap(),
            Some((
                "proxy.local".into(),
                3128,
                Some("Basic dXNlcjpwYXNz".into())
            ))
        );
        assert!(parse_proxy_url("socks5://proxy.local:1080").is_err());
    }

    /// Real-network verification of the virtio-win download
    /// path (~700MB): run manually with
    /// `cargo test virtio_win_real_download -- --ignored --nocapture`.
    /// Downloads into a temp data dir via download_virtio_win
    /// (proxy env honored), reports size/SHA-256, then deletes.
    #[test]
    #[ignore]
    fn virtio_win_real_download() {
        let dir = std::env::temp_dir().join(format!(
            "yado-virtio-win-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["iso", "tmp"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        crate::vm::manager().lock().unwrap().data_dir = dir.clone();
        let started = std::time::Instant::now();
        let result = download_virtio_win();
        let dest = dir.join("iso").join("virtio-win.iso");
        let size = std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
        println!(
            "virtio-win download: {:?} size={} elapsed={:?}",
            result,
            size,
            started.elapsed()
        );
        let _ = std::fs::remove_dir_all(&dir);
        let msg = result.expect("virtio-win download failed");
        assert!(msg.contains("SHA-256"), "{msg}");
        assert!(size > 100 * 1024 * 1024, "suspiciously small ISO: {size}");
    }

    #[test]
    fn smart_failed_parse() {
        let text = "Device Model:     WDC WD10EZEX\n\
SMART overall-health self-assessment test result: FAILED!\n\
  5 Reallocated_Sector_Ct   0x0033   001   001   005    Pre-fail  Always   FAILING_NOW 42\n\
  9 Power_On_Hours          0x0032   001   001   000    Old_age   Always       -       12345\n\
194 Temperature_Celsius     0x0022   100   100   000    Old_age   Always       -       41\n";
        // Exit bitmask bit3 set: FAILED must surface (A-H6).
        let disk = parse_smart_output("/dev/sda", text, 0x08);
        assert_eq!(disk.health, "FAILED");
        assert_eq!(disk.model, "WDC WD10EZEX");
        assert_eq!(disk.reallocated, Some(42));
        assert_eq!(disk.power_on_hours, Some(12345));
        assert_eq!(disk.temp_c, Some(41));
        // Bit3 alone (truncated text) still FAILED.
        let disk = parse_smart_output("/dev/sdb", "", 0x08);
        assert_eq!(disk.health, "FAILED");
        let ok = parse_smart_output(
            "/dev/sdc",
            "SMART overall-health self-assessment test result: PASSED\n",
            0,
        );
        assert_eq!(ok.health, "PASSED");
    }

    #[test]
    fn token_revoke_race() {
        let dir = std::env::temp_dir().join(format!("yado-token-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (id, plain) = create_token_in(&dir, "test", "read").unwrap();
        assert!(verify_token_in(&dir, &plain).is_some());
        // Concurrent verify (last_used save) vs revoke: after the
        // revoke returns, the token must stay revoked.
        let dir2 = dir.clone();
        let plain2 = plain.clone();
        let verifier = std::thread::spawn(move || {
            for _ in 0..50 {
                let _ = verify_token_in(&dir2, &plain2);
            }
        });
        revoke_token_in(&dir, &id).unwrap();
        verifier.join().unwrap();
        assert!(verify_token_in(&dir, &plain).is_none());
        // Unique IDs.
        let mut ids = std::collections::HashSet::new();
        for i in 0..8 {
            let (tid, _) = create_token_in(&dir, &format!("t{i}"), "read").unwrap();
            assert!(ids.insert(tid));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_atomic_and_sequence() {
        let dir = std::env::temp_dir().join(format!("yado-history-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        record_config_history(&dir, "v1\n", "v2\n", "test");
        record_config_history(&dir, "v2\n", "v3\n", "test");
        let entries = list_history(&dir);
        assert_eq!(entries.len(), 2);
        assert!(entries[0].seq > entries[1].seq);
        assert_eq!(
            history_text(&dir, &entries[0].name).unwrap(),
            "v2\n"
        );
        // No torn/tmp files left behind.
        for entry in std::fs::read_dir(history_dir(&dir)).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(!name.contains(".tmp"), "{name}");
        }
        // Sequence persists across "reboots" (fresh read of .seq).
        record_config_history(&dir, "v3\n", "v4\n", "test");
        let entries = list_history(&dir);
        assert_eq!(entries.len(), 3);
        assert!(entries[0].seq > entries[1].seq);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_name_validation() {
        assert!(valid_history_name("1797431760-0007"));
        assert!(!valid_history_name("../etc"));
        assert!(!valid_history_name(""));
    }
}
