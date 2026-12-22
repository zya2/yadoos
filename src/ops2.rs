//! Operations layer 2 (v0.12.0 core logic, not yet wired into
//! main.rs / web.rs / gui.rs):
//!
//!   1. Real-hardware operation set: diagnostic bundle (secrets
//!      excluded / masked), per-cause KVM guide text, first-run
//!      setup progress evaluation.
//!   2. External backup + notifications: copy `.yadobak.tar`
//!      archives to a USB/block-device mount (or any already
//!      mounted directory) with SHA-256 verification and
//!      generation pruning; webhook (HTTP/HTTPS) and SMTP
//!      notifications with a test-send path.
//!   3. History graphs: periodic host/VM metric samples,
//!      downsampling + retention, JSON output for charting.
//!   6. Per-VM firewall: typed rules, validation, nftables
//!      ruleset generation. Default policy is accept and only
//!      listed rules are emitted, so an empty rule set changes
//!      nothing about current behaviour.
//!
//! Reuse notes (checked against the v0.11.0 tree):
//! - `tls.rs` is server-side only (self-signed Web GUI cert);
//!   there is no reusable client-TLS helper. `ops.rs` has a
//!   private HTTPS GET downloader (virtio-win) built on
//!   rustls + webpki-roots; this module builds its own small
//!   client on the same crates (already in Cargo.toml) for
//!   webhook POST and SMTP STARTTLS / implicit TLS, including
//!   the same HTTPS_PROXY CONNECT handling.
//! - `backup.rs` owns archive creation/restore; external backup
//!   here only copies finished archives (`backup::list_backups`,
//!   `backup::valid_backup_name`, `ops::sha256_file`).
//! - `hostdev::firewall_rules` owns the management-plane table
//!   (`inet yadoos`, input priority -10). The VM firewall uses
//!   separate tables (`bridge yadoos_vmfw`, `inet yadoos_vmfw`
//!   at priority 0) so an "accept" exception here can never
//!   override the management-plane drop.
//! - External backup transport choice: USB/block-device mount
//!   is the only path that works with the current image.
//!   `usb_storage`/`uas` plus vfat/ext4/exfat/ntfs3 modules are
//!   seeded (build.py MODULE_SEEDS, sys::load_core_modules) and
//!   `sys::mount_fs` / `sys::scan_block_labels_pub` exist.
//!   NFS and SMB/CIFS kernel modules are NOT seeded, and there
//!   is no ssh/scp client in the image (hand-rolling SSH is
//!   not acceptable), so those are not claimed. The copy core
//!   works on any directory, so a future NFS/SMB mount (after
//!   seeding the modules) or a manually mounted share can use
//!   `copy_backups_to_dir` unchanged.
//!
//! Secrets: webhook URLs/auth and the SMTP password are treated
//! like `vnc_password` - they may live in the declarative
//! config, but config export and diagnostic bundles must strip
//! / mask them (`NOTIFY_SECRET_KEYS`, `mask_secrets`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::backup;
use crate::hostdev;
use crate::json;
use crate::ops;
use crate::settings;
use crate::state;
use crate::sys;
use crate::vm;

// ------------------------------------------------------------ helpers ----

/// Percent-encode a config value so it survives the declarative
/// config encoding (`key=value` lines, `;`/`|` joined lists)
/// regardless of the characters it contains (webhook URLs carry
/// `?`, `&`, `=`; passwords may carry anything printable).
pub fn pct_encode(value: &str) -> String {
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

pub fn pct_decode(value: &str) -> Result<String, String> {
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
    String::from_utf8(out).map_err(|_| "UTF-8として不正な値です".to_string())
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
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

fn bool01(b: bool) -> &'static str {
    if b {
        "1"
    } else {
        "0"
    }
}

fn parse_bool01(value: &str, key: &str) -> Result<bool, String> {
    match value.trim() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" | "" => Ok(false),
        other => Err(format!("{key} の値が不正です: {other}（0/1）")),
    }
}

/// Write `data` to `path` atomically (unique tmp + rename +
/// sync), the same pattern as config history / settings.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("{} を作成できません: {e}", parent.display()))?;
    }
    let tmp = vm::unique_tmp_path(path.parent().unwrap_or_else(|| Path::new(".")), "ops2");
    let result = (|| -> Result<(), String> {
        let mut f = std::fs::File::create(&tmp)
            .map_err(|e| format!("{} を作成できません: {e}", tmp.display()))?;
        f.write_all(data)
            .map_err(|e| format!("{} 書き込み失敗: {e}", path.display()))?;
        f.sync_all()
            .map_err(|e| format!("{} 同期失敗: {e}", path.display()))?;
        drop(f);
        std::fs::rename(&tmp, path).map_err(|e| format!("{} 置換失敗: {e}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

// ------------------------------------------------- secret masking ----

/// Config keys whose values are secrets. Config export must
/// strip these (like `vnc_password`); diagnostic bundles mask
/// them via `mask_secrets`.
pub const NOTIFY_SECRET_KEYS: &[&str] = &[
    "notify_webhook_url",
    "notify_webhook_auth",
    "notify_smtp_password",
];

const SECRET_KEY_WORDS: &[&str] = &[
    "password",
    "passwd",
    "pin",
    "token",
    "secret",
    "auth",
    "hash",
    "salt",
    "api_key",
    "apikey",
    "private",
    "credential",
    "webhook_url",
    // v0.13.0: peers= carries percent-encoded peer API tokens.
    "peers",
];

fn key_looks_secret(key: &str) -> bool {
    let key = key.trim().to_ascii_lowercase();
    // Whole-key, `_`-separated segment, or `_word`/`word_`
    // match so that e.g. "hostname" / "spin" do not trip the
    // "pin" rule, while "notify_webhook_url" and
    // "vnc_password" do trip theirs.
    key.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|seg| SECRET_KEY_WORDS.contains(&seg))
        || SECRET_KEY_WORDS
            .iter()
            .any(|w| key == *w || key.contains(&format!("_{w}")) || key.contains(&format!("{w}_")))
}

/// Mask secrets in arbitrary text (config, logs) before it
/// leaves the host in a diagnostic bundle:
/// - `key=value` / `key: value` lines whose key looks secret
/// - URL userinfo (`https://user:pass@host/`) and token-ish
///   query parameters (`?token=...`, `&key=...`)
/// - `Authorization:` / `Bearer ...` headers
/// - PEM private-key blocks (whole block replaced)
/// Non-secret content is preserved verbatim.
pub fn mask_secrets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_private_key = false;
    for line in text.lines() {
        if in_private_key {
            if line.contains("-----END") && line.contains("PRIVATE KEY") {
                in_private_key = false;
            }
            continue;
        }
        if line.contains("-----BEGIN") && line.contains("PRIVATE KEY") {
            out.push_str("-----BEGIN PRIVATE KEY----- (masked)\n");
            if !line.contains("-----END") {
                in_private_key = true;
            }
            continue;
        }
        out.push_str(&mask_line(line));
        out.push('\n');
    }
    if in_private_key {
        out.push_str("(masked private key block)\n");
    }
    out
}

fn mask_line(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    // Authorization / Bearer headers anywhere in the line.
    if let Some(pos) = lower.find("authorization:") {
        return format!("{}(masked)", &line[..pos + "authorization:".len()]);
    }
    if let Some(pos) = lower.find("bearer ") {
        // Only when it looks like a credential (long token).
        let rest = &line[pos + 7..];
        if rest.trim().len() >= 8 {
            return format!("{}Bearer (masked)", &line[..pos]);
        }
    }
    // key=value / key: value with a secret-looking key. The key
    // is the first token before the separator; config lines and
    // log fragments both fit this shape.
    for sep in ['=', ':'] {
        if let Some((key, _value)) = line.split_once(sep) {
            let key_token = key
                .split_whitespace()
                .last()
                .unwrap_or("")
                .trim_matches(|c| matches!(c, '[' | ']' | '"' | '\''));
            // A plausible config/log key only: URL fragments
            // (".../path?token=...") are handled by URL
            // masking below, not by whole-line masking.
            let plausible_key = !key_token.is_empty()
                && key_token.len() <= 64
                && key_token
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
            if plausible_key && key_looks_secret(key_token) {
                // The key side may itself carry a URL with
                // userinfo (log lines); mask that too.
                return format!("{}{sep}(masked)", mask_urls_in_line(key));
            }
            break;
        }
    }
    mask_urls_in_line(line)
}

/// Mask userinfo and token-ish query values in URLs on a line.
fn mask_urls_in_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    loop {
        let Some(scheme_pos) = find_url_scheme(rest) else {
            out.push_str(rest);
            break;
        };
        let (head, tail) = rest.split_at(scheme_pos);
        out.push_str(head);
        // URL runs until whitespace or a quote/bracket.
        let url_len = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
            .unwrap_or(tail.len());
        let (url, after) = tail.split_at(url_len);
        out.push_str(&mask_url(url));
        rest = after;
    }
    out
}

fn find_url_scheme(s: &str) -> Option<usize> {
    let lower = s.to_ascii_lowercase();
    let http = lower.find("http://");
    let https = lower.find("https://");
    match (http, https) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Mask one URL: userinfo password and secret query values.
/// The host/path stay visible (they are the useful part for
/// diagnosis); a webhook path token segment cannot be told
/// apart from a normal path, so callers must treat the whole
/// webhook URL as secret in config masking (key-based rule
/// above covers `notify_webhook_url=` lines).
pub fn mask_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let (authority, path_query) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let authority = match authority.rsplit_once('@') {
        Some((_userinfo, host)) => format!("(masked)@{host}"),
        None => authority.to_string(),
    };
    let path_query = match path_query.split_once('?') {
        Some((path, query)) => {
            let masked: Vec<String> = query
                .split('&')
                .map(|pair| match pair.split_once('=') {
                    Some((k, _)) if key_looks_secret(k) || k.eq_ignore_ascii_case("key") => {
                        format!("{k}=(masked)")
                    }
                    _ => pair.to_string(),
                })
                .collect();
            format!("{path}?{}", masked.join("&"))
        }
        None => path_query.to_string(),
    };
    format!("{scheme}://{authority}{path_query}")
}

/// Mask IPv4 addresses and MAC addresses (optional stricter
/// diagnostic mode). Hostnames and VM names stay.
pub fn mask_ip_mac(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for token in text.split_inclusive(|c: char| c.is_whitespace()) {
        let trimmed = token.trim_end();
        let suffix = &token[trimmed.len()..];
        // Split off trailing punctuation / prefix lengths.
        let core = trimmed.trim_matches(|c| matches!(c, '(' | ')' | '[' | ']' | ',' | ';'));
        let lead_len = trimmed.len() - trimmed.trim_start_matches(|c| matches!(c, '(' | '[')).len();
        let (lead, rest) = trimmed.split_at(lead_len);
        let trail_len = rest.len()
            - rest
                .trim_end_matches(|c| matches!(c, ')' | ']' | ',' | ';'))
                .len();
        let (core2, trail) = rest.split_at(rest.len() - trail_len);
        let _ = core;
        // Handle key=value tokens (addr=192.168.1.10/24) too.
        let (prefix, value) = match core2.rsplit_once('=') {
            Some((k, v)) if is_ipv4_or_cidr(v) || settings::valid_mac(v) => (format!("{k}="), v),
            _ => (String::new(), core2),
        };
        let masked = if is_ipv4_or_cidr(value) {
            format!("{prefix}(ip masked)")
        } else if settings::valid_mac(value) {
            format!("{prefix}(mac masked)")
        } else {
            core2.to_string()
        };
        out.push_str(lead);
        out.push_str(&masked);
        out.push_str(trail);
        out.push_str(suffix);
    }
    out
}

fn is_ipv4_or_cidr(s: &str) -> bool {
    let addr = s.split('/').next().unwrap_or("");
    addr.parse::<std::net::Ipv4Addr>().is_ok()
        && (s == addr
            || s[addr.len() + 1..]
                .parse::<u32>()
                .map(|p| p <= 32)
                .unwrap_or(false))
}

// ------------------------------------------------------ KVM guide ----

fn errno_hint(errno: i32) -> &'static str {
    match errno {
        1 => "EPERM: 権限不足、またはカーネルが仮想化を禁止しています",
        2 => "ENOENT: デバイスノードがありません",
        13 => "EACCES: アクセス権限がありません（YadoOSはrootで動くため通常は起きません）",
        16 => "EBUSY: 他のハイパーバイザ（Hyper-V / VMware / VirtualBox等）がVT-x/AMD-Vを占有している可能性があります",
        19 => "ENODEV: デバイスがありません（BIOSで仮想化支援が無効の可能性）",
        95 => "EOPNOTSUPP: CPU/BIOSが仮想化支援に対応していない、または無効化されています",
        _ => "詳細はカーネルログを確認してください",
    }
}

/// Per-cause KVM troubleshooting guide (Japanese, operator
/// facing). Pure: takes the probe result and virt facts, so it
/// is unit-testable and reusable from Web GUI / console GUI /
/// diagnostic bundle.
pub fn kvm_guide(probe: &vm::KvmProbe, virt: &hostdev::VirtInfo) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    match probe {
        vm::KvmProbe::Ready => {
            out.push("KVMは有効です。x86_64/i386ゲストは実機速度で動きます。".into());
            if virt.hypervisor {
                out.push(
                    "このホスト自体がハイパーバイザ配下です（ネスト仮想化）。性能は一段落ちます。"
                        .into(),
                );
            }
            if virt.nested_enabled == Some(false) {
                out.push(
                    "ゲスト内仮想化（nested）は無効です。ゲストの中でさらにVMを動かす場合だけ関係します。"
                        .into(),
                );
            }
        }
        vm::KvmProbe::NoVirtFlag => {
            out.push("CPUにVT-x（Intel）/ AMD-V（AMD）のフラグが見えません。VMはTCGエミュレーションで動くため、かなり遅くなります。".into());
            out.push("対処1: BIOS/UEFI設定で仮想化支援を有効化してください。項目名の例: Intel Virtualization Technology / VT-x / Vanderpool（Intel）、SVM Mode / AMD-V（AMD）。".into());
            out.push("対処2: 設定変更後は電源を一度完全に切ってから起動し直してください（再起動だけでは反映されない機種があります）。".into());
            if virt.hypervisor {
                out.push("対処3: このホスト自体が仮想マシン配下です。外側のハイパーバイザで「ネスト仮想化 / VT-xをゲストに公開」を有効化してください（Hyper-V: Set-VMProcessor -ExposeVirtualizationExtensions $true、VMware: 「Intel VT-x/EPTまたはAMD-V/RVIを仮想化」、VirtualBox: ネステッドVT-x/AMD-V）。".into());
            }
            out.push("対処4: 古いCPU（VT-x非対応世代）の場合は有効化できません。その場合はTCGのまま使うか、別の実機を使ってください。".into());
        }
        vm::KvmProbe::ModuleNotLoaded(detail) => {
            out.push("CPUフラグは見えていますが、kvm_intel/kvm_amdモジュールの読み込みに失敗しました。VMはTCGで動きます。".into());
            if !detail.is_empty() {
                out.push(format!("詳細: {detail}"));
            }
            if detail.contains("disabled by bios") {
                out.push("カーネルログに「disabled by bios」とあります。BIOS/UEFIでVT-x/AMD-Vが無効化（ロック）されています。有効化して電源を入れ直してください。".into());
            } else {
                out.push("対処1: BIOS/UEFIでVT-x/AMD-Vが有効か確認してください（フラグが見えていてもBIOSでロックされている場合があります）。".into());
                out.push("対処2: 他のハイパーバイザやセキュリティ機能（WindowsのHyper-V / コア分離など、デュアルブート環境）がVT-xを占有していないか確認してください。".into());
                out.push("対処3: 再起動しても直らない場合は、診断バンドルを生成してカーネルログ部分を確認してください。".into());
            }
        }
        vm::KvmProbe::DevKvmMissing => {
            out.push(
                "モジュールは読み込まれていますが /dev/kvm がありません。VMはTCGで動きます。"
                    .into(),
            );
            out.push("対処: 再起動してください。それでも出る場合は診断バンドルでモジュール読み込み状態を確認してください（devtmpfsの作成遅れは起動直後に自動で数回待つため、通常は一時的です）。".into());
        }
        vm::KvmProbe::OpenFailed(errno) => {
            out.push(format!(
                "/dev/kvm を開けません（errno {errno}: {}）。VMはTCGで動きます。",
                errno_hint(*errno)
            ));
            out.push("対処: 再起動して直るか確認してください。直らない場合は診断バンドルを生成してください。".into());
        }
        vm::KvmProbe::ApiMismatch(version, errno) => {
            out.push(format!(
                "KVM APIバージョン確認に失敗しました（戻り値 {version}、errno {errno}、12が必要です）。VM起動時はQEMUが accel=kvm:tcg で実試行し、使えなければ自動でTCGに落ちます。"
            ));
            out.push("対処: VMを1台起動して、VM画面の加速表示がKVMかTCGか確認してください。TCGのままなら再起動とBIOS設定を確認し、診断バンドルを生成してください。".into());
        }
        vm::KvmProbe::CreateVmFailed(errno) => {
            out.push(format!(
                "KVM_CREATE_VMに失敗しました（errno {errno}: {}）。VM起動時はQEMUが accel=kvm:tcg で実試行します。",
                errno_hint(*errno)
            ));
            out.push(
                "対処1: 他のハイパーバイザがVT-x/AMD-Vを占有していないか確認してください。".into(),
            );
            out.push("対処2: BIOS/UEFIの仮想化支援設定を確認し、電源を入れ直してください。".into());
        }
    }
    if !matches!(probe, vm::KvmProbe::Ready) {
        out.push("補足: KVMが無効でもVM自体はTCGで起動できます（x86_64ゲストは実機の数分の一程度の速度）。設定やデータが壊れることはありません。".into());
    }
    out
}

// --------------------------------------------------- setup progress ----

/// Facts the setup checklist is judged from. Collected by
/// `collect_setup_facts` on the host; pure evaluation in
/// `evaluate_setup` so the rules are unit-testable.
#[derive(Clone, Debug, Default)]
pub struct SetupFacts {
    pub installed: bool, // not live mode, data on disk
    pub live_mode: bool,
    pub has_admin: bool, // enabled admin account exists
    pub has_ip: bool,    // management IP present
    pub kvm_ready: bool,
    pub kvm_ack_tcg: bool,   // operator accepted TCG operation
    pub nic_roles_set: bool, // explicit NIC role separation
    pub vm_count: usize,
    pub media_count: usize, // ISO / disk images in library
    pub backup_count: usize,
    pub backup_schedule_set: bool,
    pub ext_backup_set: bool, // external backup configured
    pub notify_set: bool,     // webhook or SMTP configured
    pub cert_fingerprint: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SetupStep {
    pub id: &'static str,
    pub label: String,
    pub done: bool,
    pub required: bool,
    pub detail: String,
    pub hint: String,
}

#[derive(Clone, Debug)]
pub struct SetupProgress {
    pub steps: Vec<SetupStep>,
    pub required_done: usize,
    pub required_total: usize,
    /// 0..=100 over required steps only.
    pub percent: u32,
    pub complete: bool,
}

pub fn evaluate_setup(facts: &SetupFacts) -> SetupProgress {
    let mut steps: Vec<SetupStep> = Vec::new();
    let mut push = |id, label: &str, done, required, detail: String, hint: &str| {
        steps.push(SetupStep {
            id,
            label: label.to_string(),
            done,
            required,
            detail,
            hint: hint.to_string(),
        });
    };
    push(
        "install",
        "内蔵ディスクへインストール",
        facts.installed && !facts.live_mode,
        true,
        if facts.live_mode {
            "ライブモードで起動中（再起動で設定・VMが消えます）".into()
        } else if facts.installed {
            "データパーティションに保存されています".into()
        } else {
            "データがRAM上のみです".into()
        },
        "ホスト画面のインストーラーから内蔵ディスクへインストールしてください",
    );
    push(
        "admin",
        "管理者アカウント作成",
        facts.has_admin,
        true,
        if facts.has_admin {
            "管理者アカウントがあります（PINのみログインは無効化済み）".into()
        } else {
            "PINのみでログインしています".into()
        },
        "アカウント画面で管理者を作成してください",
    );
    push(
        "network",
        "ネットワーク接続（管理IP取得）",
        facts.has_ip,
        true,
        if facts.has_ip {
            "管理IPがあります".into()
        } else {
            "管理IPがまだありません".into()
        },
        "LANケーブルとDHCPを確認してください。USB NICは挿し直しでも検出します",
    );
    push(
        "kvm",
        "KVM有効化（またはTCG運用の確認）",
        facts.kvm_ready || facts.kvm_ack_tcg,
        true,
        if facts.kvm_ready {
            "KVM有効".into()
        } else if facts.kvm_ack_tcg {
            "TCG運用を確認済み（低速）".into()
        } else {
            "KVM無効（TCGで低速）".into()
        },
        "BIOSでVT-x/AMD-Vを有効化してください。TCGのままでよければ確認済みにしてください",
    );
    push(
        "vm",
        "VMを1台作成",
        facts.vm_count > 0,
        true,
        format!("VM {}台", facts.vm_count),
        "VM作成ウィザードから作成してください（ISOはメディア画面へ）",
    );
    push(
        "backup",
        "バックアップを1回取得",
        facts.backup_count > 0,
        true,
        format!("バックアップ {}件", facts.backup_count),
        "バックアップ画面でVMまたは設定のバックアップを取得してください",
    );
    push(
        "nic_roles",
        "NIC役割の分離（管理用/VM用）",
        facts.nic_roles_set,
        false,
        if facts.nic_roles_set {
            "役割分離が設定されています".into()
        } else {
            "全NIC兼用（従来動作）".into()
        },
        "NICが2枚以上ある場合は、ホスト画面で管理用とVM用を分けることを推奨します",
    );
    push(
        "media",
        "インストールメディア登録",
        facts.media_count > 0,
        false,
        format!("メディア {}件", facts.media_count),
        "メディア画面からISOをアップロード、またはvirtio-winを取得してください",
    );
    push(
        "backup_schedule",
        "定期バックアップ設定",
        facts.backup_schedule_set,
        false,
        if facts.backup_schedule_set {
            "毎日自動バックアップが設定されています".into()
        } else {
            "手動バックアップのみです".into()
        },
        "ホスト設定でバックアップスケジュール（HH:MM）を設定してください",
    );
    push(
        "ext_backup",
        "外部バックアップ先設定",
        facts.ext_backup_set,
        false,
        if facts.ext_backup_set {
            "外部コピーが設定されています".into()
        } else {
            "バックアップは本体内のみです（ディスク故障で共倒れします）".into()
        },
        "USBディスク等へ外部バックアップを設定してください",
    );
    push(
        "notify",
        "通知設定（Webhook/メール）",
        facts.notify_set,
        false,
        if facts.notify_set {
            "通知先が設定されています".into()
        } else {
            "異常が起きても画面を見るまで分かりません".into()
        },
        "通知設定でWebhookまたはSMTPを設定し、テスト送信で確認してください",
    );
    let required_total = steps.iter().filter(|s| s.required).count();
    let required_done = steps.iter().filter(|s| s.required && s.done).count();
    let percent = if required_total == 0 {
        100
    } else {
        (required_done * 100 / required_total) as u32
    };
    SetupProgress {
        complete: required_done == required_total,
        steps,
        required_done,
        required_total,
        percent,
    }
}

/// Collect setup facts from the live host. `notify` /
/// `ext_backup` configs are passed in because their declarative
/// storage is part of the v0.12.0 wiring (not in Settings yet).
pub fn collect_setup_facts(
    notify: &NotifyConfig,
    ext_backup: &ExtBackupConfig,
    kvm_ack_tcg: bool,
) -> SetupFacts {
    let cfg = settings::get();
    let shared = state::shared();
    let media_count = ["iso", "images"]
        .iter()
        .map(|sub| {
            std::fs::read_dir(vm::data_dir().join(sub))
                .map(|d| d.flatten().count())
                .unwrap_or(0)
        })
        .sum();
    SetupFacts {
        installed: *shared.persistence_data.lock().unwrap(),
        live_mode: *shared.live_mode.lock().unwrap(),
        has_admin: crate::accounts::has_admin(),
        has_ip: shared.ip.lock().unwrap().is_some() || !hostdev::management_ips().is_empty(),
        kvm_ready: vm::kvm_probe() == vm::KvmProbe::Ready,
        kvm_ack_tcg,
        nic_roles_set: hostdev::role_separation_active(),
        vm_count: vm::config_snapshot().vms.len(),
        media_count,
        backup_count: backup::list_backups().len(),
        backup_schedule_set: settings::valid_hhmm(&cfg.backup_schedule),
        ext_backup_set: ext_backup.enabled,
        notify_set: notify.enabled && (notify.has_webhook() || notify.has_smtp()),
        cert_fingerprint: crate::tls::fingerprint(),
    }
}

// ------------------------------------------------ diagnostic bundle ----

#[derive(Clone, Debug, Default)]
pub struct DiagOptions {
    /// Also mask IPv4/MAC addresses (stricter sharing).
    pub mask_ip_mac: bool,
    /// Max log lines included (0 = default 200).
    pub log_lines: usize,
}

#[derive(Clone, Debug)]
pub struct DiagBundle {
    pub filename: String,
    pub zip_bytes: Vec<u8>,
    pub entries: Vec<String>,
}

/// Stored (uncompressed) zip writer, matching the reader in
/// zip.rs (method 0 only). Entry names are validated by the
/// caller; this writer refuses traversal names itself.
pub fn write_stored_zip(entries: &[(String, Vec<u8>)], unix: i64) -> Result<Vec<u8>, String> {
    let (dos_time, dos_date) = dos_datetime(unix);
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, data) in entries {
        if name.is_empty()
            || name.contains("..")
            || name.starts_with('/')
            || name.contains('\\')
            || name.len() > 100
        {
            return Err(format!("zip内の不正なパス: {name}"));
        }
        if data.len() > u32::MAX as usize {
            return Err(format!("{name} が大きすぎます"));
        }
        let crc = crate::zip::crc32(data);
        let local_off = out.len() as u32;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 names
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&dos_time.to_le_bytes());
        central.extend_from_slice(&dos_date.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        central.extend_from_slice(&0u32.to_le_bytes()); // external attr
        central.extend_from_slice(&local_off.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
}

fn dos_datetime(unix: i64) -> (u16, u16) {
    // JST wall clock, clamped to the DOS epoch range.
    let jst = state::fmt_jst(unix);
    let parse = |range: std::ops::Range<usize>| -> u32 {
        jst.get(range).and_then(|s| s.parse().ok()).unwrap_or(0)
    };
    let (year, month, day) = (parse(0..4), parse(5..7), parse(8..10));
    let (hour, min, sec) = (parse(11..13), parse(14..16), parse(17..19));
    if !(1980..=2107).contains(&year) {
        return (0, (1 << 5) | 1); // 1980-01-01
    }
    let time = ((hour << 11) | (min << 5) | (sec / 2)) as u16;
    let date = (((year - 1980) << 9) | (month << 5) | day) as u16;
    (time, date)
}

/// Build the diagnostic bundle. Everything textual passes
/// through `mask_secrets` (and optionally IP/MAC masking).
/// Never included: accounts.conf (hashes/VNC passwords), TLS
/// private key, API tokens, VM disks, backup archives.
pub fn build_diag_bundle(options: &DiagOptions) -> DiagBundle {
    let now = state::unix_now();
    let finish = |text: String| -> Vec<u8> {
        let masked = mask_secrets(&text);
        let masked = if options.mask_ip_mac {
            mask_ip_mac(&masked)
        } else {
            masked
        };
        masked.into_bytes()
    };
    let info = vm::host_info();
    let virt = hostdev::virt_info();
    let probe = vm::kvm_probe();
    let cfg = settings::get();
    let shared = state::shared();
    let health = ops::host_health();
    let statuses = vm::statuses();
    let backups = backup::list_backups();
    let (fw_ok, fw_rules) = hostdev::firewall_status();

    let mut summary = String::new();
    summary.push_str(&format!(
        "{} ({}) v{}\n生成: {} JST\nホスト名: {}\n起動スロット: {}\nライブモード: {}\nデータ永続化: {}\n稼働時間: {}\n",
        crate::brand::NAME,
        crate::brand::NAME_JP,
        state::VERSION,
        state::fmt_jst(now),
        cfg.hostname,
        {
            let slot = crate::update::booted_slot();
            if slot.is_empty() { "(不明)".to_string() } else { slot }
        },
        if *shared.live_mode.lock().unwrap() { "はい" } else { "いいえ" },
        if *shared.persistence_data.lock().unwrap() { "ディスク" } else { "RAMのみ" },
        state::fmt_uptime(info.uptime_secs),
    ));
    summary.push_str(&format!(
        "CPU: {} x{}\nメモリ: 使用可能 {} / 合計 {} MiB\nデータ: 空き {} / 合計 {}\nQEMU: {}\n加速: {} ({})\n管理IP: {}\nWeb GUI証明書SHA-256: {}\n管理面ファイアウォール: {}（{}ルール）\n",
        info.cpu_model,
        info.cpu_count,
        info.mem_available_mib,
        info.mem_total_mib,
        vm::fmt_bytes(info.data_free_bytes),
        vm::fmt_bytes(info.data_total_bytes),
        info.qemu_version,
        info.accel.to_uppercase(),
        probe.reason(),
        hostdev::management_ips().join(", "),
        crate::tls::fingerprint(),
        if fw_ok { "適用済み" } else { "未適用/失敗" },
        fw_rules,
    ));
    if let Some(degraded) = vm::config_degraded() {
        summary.push_str(&format!("設定劣化警告: {degraded}\n"));
    }
    for alert in &health.alerts {
        summary.push_str(&format!("アラート[{}]: {}\n", alert.level, alert.message));
    }
    summary.push_str("\nこのバンドルにはパスワード・トークン・秘密鍵・アカウントハッシュは含まれません（マスク済み）。\n");
    if !options.mask_ip_mac {
        summary.push_str(
            "IPアドレス・MACアドレス・VM名・ホスト名は含まれます。共有先に注意してください。\n",
        );
    }

    let mut kvm_text = format!(
        "判定: {}\n概要: {}\n\nチェックリスト:\n",
        probe.reason(),
        virt.summary()
    );
    for row in &virt.kvm_rows {
        kvm_text.push_str(&format!(
            "- [{}] {}: {}\n",
            if row.ok { "OK" } else { "NG" },
            row.label,
            row.detail
        ));
    }
    kvm_text.push_str("\nガイド:\n");
    for line in kvm_guide(&probe, &virt) {
        kvm_text.push_str(&format!("- {line}\n"));
    }

    let mut net_text = String::new();
    for iface in hostdev::list_ifaces() {
        net_text.push_str(&format!(
            "{} {} driver={} carrier={} operstate={} master={} addr={} mac={} speed={} mtu={} usb={} role={}\n",
            iface.name,
            if iface.is_bridge { "bridge" } else { "nic" },
            iface.driver,
            iface.carrier,
            iface.operstate,
            if iface.master.is_empty() { "-" } else { &iface.master },
            if iface.addr.is_empty() { "-" } else { &iface.addr },
            iface.mac,
            iface.speed_label(),
            iface.mtu,
            iface.usb,
            if iface.is_bridge {
                hostdev::iface_role(&iface, &hostdev::effective_roles())
            } else {
                hostdev::role_for_mac(&iface.mac, &hostdev::effective_roles()).to_string()
            },
        ));
    }
    net_text.push_str(&format!(
        "デフォルトゲートウェイ: {}\nDNS: {}\n管理IP: {}\n",
        sys::default_gateway()
            .map(|(gw, dev)| format!("{} ({dev})", sys::fmt_ip(gw)))
            .unwrap_or_else(|| "なし".into()),
        sys::dns_servers().join(", "),
        hostdev::management_ips().join(", "),
    ));
    for bridge in &cfg.bridges {
        net_text.push_str(&format!(
            "ブリッジ {} uplink={} ip_mode={} ip={} mask={} gateway={} dns={} dhcp_server={}\n",
            bridge.name,
            if bridge.uplink.is_empty() {
                "(内部)"
            } else {
                &bridge.uplink
            },
            bridge.ip_mode,
            bridge.ip,
            bridge.mask,
            bridge.gateway,
            bridge.dns,
            bridge.dhcp_server,
        ));
    }

    let mut vm_text = String::new();
    for st in &statuses {
        let d = &st.def;
        vm_text.push_str(&format!(
            "VM {}「{}」arch={} {} accel={} vcpu={} ram={}MiB disks={} 実容量={} autostart={} watchdog={}\n",
            d.id,
            d.name,
            d.arch,
            if st.running { "稼働中" } else { "停止中" },
            st.accel,
            d.vcpu,
            d.ram_mib,
            d.disks.len(),
            vm::fmt_bytes(st.disk_actual_bytes),
            d.autostart,
            d.watchdog,
        ));
        for (i, nic) in d.nics.iter().enumerate() {
            vm_text.push_str(&format!(
                "  NIC{i} {} mode={} bridge={} vlan={} mac={} connected={} forwards={}\n",
                nic.model,
                nic.mode,
                nic.bridge,
                nic.vlan,
                d.mac_for(i),
                nic.connected,
                vm::render_forwards(&nic.forwards),
            ));
        }
    }
    if statuses.is_empty() {
        vm_text.push_str("VMはありません。\n");
    }

    let mut health_text = String::new();
    for (sensor, temp) in &health.temps {
        health_text.push_str(&format!("温度 {sensor}: {temp:.1}℃\n"));
    }
    for disk in &health.smart {
        health_text.push_str(&format!(
            "SMART {} model={} health={} temp={:?} power_on_hours={:?} reallocated={:?}\n",
            disk.device,
            disk.model,
            disk.health,
            disk.temp_c,
            disk.power_on_hours,
            disk.reallocated
        ));
    }
    if !health.smart_note.is_empty() {
        health_text.push_str(&format!("SMART注記: {}\n", health.smart_note));
    }
    for alert in &health.alerts {
        health_text.push_str(&format!("アラート[{}]: {}\n", alert.level, alert.message));
    }

    let mut backup_text = format!(
        "保持数: {}（0=無制限） スケジュール: {}\n",
        cfg.backup_keep,
        if cfg.backup_schedule.is_empty() {
            "なし"
        } else {
            &cfg.backup_schedule
        }
    );
    for b in &backups {
        backup_text.push_str(&format!(
            "{} kind={} vm={}「{}」created={} size={} consistency={}\n",
            b.name,
            b.kind,
            b.vm_id,
            b.vm_name,
            state::fmt_jst(b.created),
            vm::fmt_bytes(b.bytes),
            b.consistency,
        ));
    }

    // Accounts: names/roles only. Hashes and VNC passwords are
    // never read into the bundle.
    let mut account_text = String::new();
    for account in crate::accounts::list() {
        account_text.push_str(&format!(
            "{} role={} enabled={}\n",
            account.name,
            account.role.as_str(),
            account.enabled
        ));
    }
    if account_text.is_empty() {
        account_text.push_str("アカウントなし（PINログイン）\n");
    }

    let log_limit = if options.log_lines == 0 {
        200
    } else {
        options.log_lines.min(2000)
    };
    let log_lines = shared.log.lock().unwrap().clone();
    let log_text = log_lines
        .iter()
        .skip(log_lines.len().saturating_sub(log_limit))
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");

    // Masked declarative config (vnc_password and any future
    // notify secrets are masked by mask_secrets key rules).
    let config_text = vm::render_config(&vm::config_snapshot());

    let entries: Vec<(String, Vec<u8>)> = vec![
        ("summary.txt".into(), finish(summary)),
        ("kvm.txt".into(), finish(kvm_text)),
        ("network.txt".into(), finish(net_text)),
        ("vms.txt".into(), finish(vm_text)),
        ("health.txt".into(), finish(health_text)),
        ("backups.txt".into(), finish(backup_text)),
        ("accounts.txt".into(), finish(account_text)),
        ("config-masked.conf".into(), finish(config_text)),
        ("log.txt".into(), finish(log_text)),
    ];
    let names: Vec<String> = entries.iter().map(|(n, _)| n.clone()).collect();
    let zip_bytes = write_stored_zip(&entries, now).unwrap_or_default();
    DiagBundle {
        filename: format!("yadoos-diag-{now}.zip"),
        zip_bytes,
        entries: names,
    }
}

/// Save a diagnostic bundle under `<data>/diag/` and return
/// its path. The caller serves it as a download; old bundles
/// are pruned to the newest 5.
pub fn save_diag_bundle(options: &DiagOptions) -> Result<PathBuf, String> {
    let bundle = build_diag_bundle(options);
    if bundle.zip_bytes.is_empty() {
        return Err("診断バンドルの生成に失敗しました".into());
    }
    let dir = vm::data_dir().join("diag");
    let path = dir.join(&bundle.filename);
    write_atomic(&path, &bundle.zip_bytes)?;
    sys::sync_disks();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().starts_with("yadoos-diag-"))
                    .unwrap_or(false)
            })
            .collect();
        files.sort();
        while files.len() > 5 {
            let old = files.remove(0);
            if old != path {
                let _ = std::fs::remove_file(old);
            }
        }
    }
    state::log_line(format!(
        "[diag] 診断バンドルを生成しました: {}（{}）",
        bundle.filename,
        vm::fmt_bytes(bundle.zip_bytes.len() as u64)
    ));
    Ok(path)
}

// ---------------------------------------------------- notifications ----

/// Notification event kinds (stable strings for config/API).
pub const NOTIFY_EVENTS: &[&str] = &[
    "alert",       // host health alert (disk/temp/SMART/config)
    "backup_ok",   // backup / external copy succeeded
    "backup_fail", // backup / external copy failed
    "vm_crash",    // watchdog saw a crash / gave up
    "update",      // A/B update / rollback result
    "test",        // test send (always delivered when configured)
];

#[derive(Clone, Debug, PartialEq)]
pub struct NotifyEvent {
    pub kind: String,  // one of NOTIFY_EVENTS
    pub level: String, // "info" | "warn" | "crit"
    pub title: String,
    pub message: String,
    pub unix: i64,
}

impl NotifyEvent {
    pub fn new(kind: &str, level: &str, title: &str, message: &str) -> NotifyEvent {
        NotifyEvent {
            kind: kind.to_string(),
            level: level.to_string(),
            title: title.to_string(),
            message: message.to_string(),
            unix: state::unix_now(),
        }
    }
    pub fn test() -> NotifyEvent {
        NotifyEvent::new(
            "test",
            "info",
            "YadoOS テスト通知",
            "通知設定のテスト送信です。これが届いていれば設定は正しく動いています。",
        )
    }
    fn level_rank(level: &str) -> u32 {
        match level {
            "crit" => 2,
            "warn" => 1,
            _ => 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NotifyConfig {
    pub enabled: bool,
    pub webhook_url: String,    // secret (may embed a token)
    pub webhook_format: String, // "generic" | "discord" | "slack"
    pub webhook_auth: String,   // secret: Authorization header value, "" = none
    pub smtp_host: String,
    pub smtp_port: u16,        // 0 = default by security mode
    pub smtp_security: String, // "starttls" | "tls" | "none"
    pub smtp_user: String,
    pub smtp_password: String, // secret
    pub smtp_from: String,
    pub smtp_to: String,     // comma-separated addresses
    pub events: Vec<String>, // subscribed kinds; empty = all except test-only
    pub min_level: String,   // "info" | "warn" | "crit"
    pub cooldown_secs: u32,  // same kind+title repeat suppression
}

impl Default for NotifyConfig {
    fn default() -> Self {
        NotifyConfig {
            enabled: false,
            webhook_url: String::new(),
            webhook_format: "generic".into(),
            webhook_auth: String::new(),
            smtp_host: String::new(),
            smtp_port: 0,
            smtp_security: "starttls".into(),
            smtp_user: String::new(),
            smtp_password: String::new(),
            smtp_from: String::new(),
            smtp_to: String::new(),
            events: Vec::new(),
            min_level: "warn".into(),
            cooldown_secs: 3600,
        }
    }
}

impl NotifyConfig {
    pub fn has_webhook(&self) -> bool {
        !self.webhook_url.trim().is_empty()
    }
    pub fn has_smtp(&self) -> bool {
        !self.smtp_host.trim().is_empty() && !self.smtp_to.trim().is_empty()
    }
    pub fn smtp_effective_port(&self) -> u16 {
        if self.smtp_port != 0 {
            self.smtp_port
        } else {
            match self.smtp_security.as_str() {
                "tls" => 465,
                "none" => 25,
                _ => 587,
            }
        }
    }
    pub fn wants(&self, event: &NotifyEvent) -> bool {
        if !self.enabled {
            return false;
        }
        if event.kind != "test" {
            if !self.events.is_empty() && !self.events.iter().any(|e| e == &event.kind) {
                return false;
            }
            if NotifyEvent::level_rank(&event.level) < NotifyEvent::level_rank(&self.min_level) {
                return false;
            }
        }
        self.has_webhook() || self.has_smtp()
    }

    pub fn validate(&self) -> Result<(), String> {
        if !matches!(
            self.webhook_format.as_str(),
            "generic" | "discord" | "slack"
        ) {
            return Err(format!(
                "Webhook形式は generic/discord/slack のどれかです: {}",
                self.webhook_format
            ));
        }
        if self.has_webhook() {
            parse_http_url(self.webhook_url.trim())?;
        }
        if self.webhook_auth.contains(['\r', '\n']) {
            return Err("Webhook認証ヘッダに改行は使えません".into());
        }
        if !matches!(self.smtp_security.as_str(), "starttls" | "tls" | "none") {
            return Err(format!(
                "SMTPセキュリティは starttls/tls/none のどれかです: {}",
                self.smtp_security
            ));
        }
        if !matches!(self.min_level.as_str(), "info" | "warn" | "crit") {
            return Err(format!(
                "通知の最低レベルは info/warn/crit のどれかです: {}",
                self.min_level
            ));
        }
        for event in &self.events {
            if !NOTIFY_EVENTS.contains(&event.as_str()) {
                return Err(format!("不明な通知イベントです: {event}"));
            }
        }
        if self.cooldown_secs > 7 * 24 * 3600 {
            return Err("通知クールダウンは7日以内にしてください".into());
        }
        if !self.smtp_host.trim().is_empty() {
            let host = self.smtp_host.trim();
            if host.contains([' ', '/', '@', '\r', '\n']) || host.is_empty() {
                return Err(format!("SMTPホストが不正です: {host}"));
            }
            // Never send a password in cleartext.
            if self.smtp_security == "none" && !self.smtp_password.is_empty() {
                return Err(
                    "SMTPセキュリティ「なし」でパスワードは送信できません（starttls か tls を選んでください）"
                        .into(),
                );
            }
            if self.smtp_from.trim().is_empty() {
                return Err("SMTP送信元アドレスを設定してください".into());
            }
            validate_email(self.smtp_from.trim())?;
            if self.smtp_to.trim().is_empty() {
                return Err("SMTP宛先アドレスを設定してください".into());
            }
            for addr in self.smtp_to.split(',') {
                validate_email(addr.trim())?;
            }
            if self.smtp_user.contains(['\r', '\n']) || self.smtp_password.contains(['\r', '\n']) {
                return Err("SMTPユーザー名/パスワードに改行は使えません".into());
            }
        }
        if self.enabled && !self.has_webhook() && !self.has_smtp() {
            return Err(
                "通知を有効にするにはWebhook URLかSMTP（ホスト+宛先）を設定してください".into(),
            );
        }
        Ok(())
    }

    /// Declarative [host] key/value pairs. Secret values are
    /// percent-encoded like everything else; export must strip
    /// NOTIFY_SECRET_KEYS (see module docs).
    pub fn render_pairs(&self) -> Vec<(String, String)> {
        vec![
            ("notify_enabled".into(), bool01(self.enabled).into()),
            ("notify_webhook_url".into(), pct_encode(&self.webhook_url)),
            ("notify_webhook_format".into(), self.webhook_format.clone()),
            ("notify_webhook_auth".into(), pct_encode(&self.webhook_auth)),
            ("notify_smtp_host".into(), pct_encode(&self.smtp_host)),
            ("notify_smtp_port".into(), self.smtp_port.to_string()),
            ("notify_smtp_security".into(), self.smtp_security.clone()),
            ("notify_smtp_user".into(), pct_encode(&self.smtp_user)),
            (
                "notify_smtp_password".into(),
                pct_encode(&self.smtp_password),
            ),
            ("notify_smtp_from".into(), pct_encode(&self.smtp_from)),
            ("notify_smtp_to".into(), pct_encode(&self.smtp_to)),
            ("notify_events".into(), self.events.join(",")),
            ("notify_min_level".into(), self.min_level.clone()),
            (
                "notify_cooldown_secs".into(),
                self.cooldown_secs.to_string(),
            ),
        ]
    }

    pub fn parse_pairs(get: &dyn Fn(&str) -> Option<String>) -> Result<NotifyConfig, String> {
        let mut cfg = NotifyConfig::default();
        let text = |key: &str| -> Result<Option<String>, String> {
            match get(key) {
                Some(v) => Ok(Some(pct_decode(&v)?)),
                None => Ok(None),
            }
        };
        if let Some(v) = get("notify_enabled") {
            cfg.enabled = parse_bool01(&v, "notify_enabled")?;
        }
        if let Some(v) = text("notify_webhook_url")? {
            cfg.webhook_url = v;
        }
        if let Some(v) = get("notify_webhook_format") {
            cfg.webhook_format = v;
        }
        if let Some(v) = text("notify_webhook_auth")? {
            cfg.webhook_auth = v;
        }
        if let Some(v) = text("notify_smtp_host")? {
            cfg.smtp_host = v;
        }
        if let Some(v) = get("notify_smtp_port") {
            cfg.smtp_port = v
                .parse()
                .map_err(|_| format!("notify_smtp_port の値が不正です: {v}"))?;
        }
        if let Some(v) = get("notify_smtp_security") {
            cfg.smtp_security = v;
        }
        if let Some(v) = text("notify_smtp_user")? {
            cfg.smtp_user = v;
        }
        if let Some(v) = text("notify_smtp_password")? {
            cfg.smtp_password = v;
        }
        if let Some(v) = text("notify_smtp_from")? {
            cfg.smtp_from = v;
        }
        if let Some(v) = text("notify_smtp_to")? {
            cfg.smtp_to = v;
        }
        if let Some(v) = get("notify_events") {
            cfg.events = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(v) = get("notify_min_level") {
            cfg.min_level = v;
        }
        if let Some(v) = get("notify_cooldown_secs") {
            cfg.cooldown_secs = v
                .parse()
                .map_err(|_| format!("notify_cooldown_secs の値が不正です: {v}"))?;
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Masked one-line summary for UI/logs (never the secrets).
    pub fn summary(&self) -> String {
        let webhook = if self.has_webhook() {
            match parse_http_url(self.webhook_url.trim()) {
                Ok(u) => format!(
                    "Webhook {}://{} ({})",
                    if u.tls { "https" } else { "http" },
                    u.host,
                    self.webhook_format
                ),
                Err(_) => "Webhook (不正なURL)".into(),
            }
        } else {
            "Webhookなし".into()
        };
        let smtp = if self.has_smtp() {
            format!(
                "SMTP {}:{} ({}) → {}",
                self.smtp_host,
                self.smtp_effective_port(),
                self.smtp_security,
                self.smtp_to
            )
        } else {
            "SMTPなし".into()
        };
        format!(
            "通知{}: {} / {} / 最低レベル {} / クールダウン {}秒",
            if self.enabled { "有効" } else { "無効" },
            webhook,
            smtp,
            self.min_level,
            self.cooldown_secs
        )
    }
}

pub fn validate_email(addr: &str) -> Result<(), String> {
    let bad = || format!("メールアドレスが不正です: {addr}");
    if addr.len() > 254 || addr.contains([' ', '\r', '\n', '<', '>', '(', ')', ',', ';', '"']) {
        return Err(bad());
    }
    let (local, domain) = addr.split_once('@').ok_or_else(bad)?;
    if local.is_empty() || domain.is_empty() || domain.starts_with('.') || domain.ends_with('.') {
        return Err(bad());
    }
    if !domain.contains('.') && domain != "localhost" {
        return Err(bad());
    }
    Ok(())
}

/// Repeat suppression: same kind+title within the cooldown is
/// sent once. Pure state machine; the caller owns the gate
/// (e.g. in the ops alert loop) or uses `notify_gated`.
#[derive(Default)]
pub struct NotifyGate {
    last_sent: HashMap<String, i64>,
}

impl NotifyGate {
    pub fn new() -> NotifyGate {
        NotifyGate::default()
    }
    pub fn should_send(&mut self, event: &NotifyEvent, cooldown_secs: u32, now: i64) -> bool {
        if event.kind == "test" || cooldown_secs == 0 {
            return true;
        }
        let key = format!("{}|{}", event.kind, event.title);
        if let Some(last) = self.last_sent.get(&key) {
            if now - *last < cooldown_secs as i64 {
                return false;
            }
        }
        self.last_sent.insert(key, now);
        // Bound memory: drop entries older than a day.
        self.last_sent.retain(|_, t| now - *t < 24 * 3600);
        true
    }
}

fn global_gate() -> &'static Mutex<NotifyGate> {
    static GATE: OnceLock<Mutex<NotifyGate>> = OnceLock::new();
    GATE.get_or_init(|| Mutex::new(NotifyGate::new()))
}

#[derive(Clone, Debug)]
pub struct NotifyResult {
    pub channel: String, // "webhook" | "smtp"
    pub ok: bool,
    pub detail: String,
}

/// Send one event to every configured channel. Blocking
/// (network timeouts ~15s): call from a worker thread, never
/// from the GUI frame loop or a web request handler inline
/// without spawning. Failures are reported per channel and
/// logged without secrets.
pub fn notify(cfg: &NotifyConfig, event: &NotifyEvent) -> Vec<NotifyResult> {
    let mut results = Vec::new();
    if cfg.has_webhook() {
        let result = send_webhook(cfg, event);
        results.push(NotifyResult {
            channel: "webhook".into(),
            ok: result.is_ok(),
            detail: result.unwrap_or_else(|e| e),
        });
    }
    if cfg.has_smtp() {
        let result = send_smtp(cfg, event);
        results.push(NotifyResult {
            channel: "smtp".into(),
            ok: result.is_ok(),
            detail: result.unwrap_or_else(|e| e),
        });
    }
    for r in &results {
        state::log_line(format!(
            "[notify] {} {}: {} ({})",
            event.kind,
            r.channel,
            if r.ok { "送信成功" } else { "送信失敗" },
            r.detail
        ));
    }
    results
}

/// `notify` with subscription/level filtering and the global
/// cooldown gate. Returns an empty vec when filtered out.
pub fn notify_gated(cfg: &NotifyConfig, event: &NotifyEvent) -> Vec<NotifyResult> {
    if !cfg.wants(event) {
        return Vec::new();
    }
    if !global_gate()
        .lock()
        .unwrap()
        .should_send(event, cfg.cooldown_secs, state::unix_now())
    {
        return Vec::new();
    }
    notify(cfg, event)
}

/// Test send: bypasses subscription/level/cooldown, requires
/// at least one configured channel (enabled flag not needed,
/// so the operator can test before enabling).
pub fn notify_test(cfg: &NotifyConfig) -> Result<Vec<NotifyResult>, String> {
    cfg.validate()?;
    if !cfg.has_webhook() && !cfg.has_smtp() {
        return Err("Webhook URLかSMTP（ホスト+宛先）を設定してください".into());
    }
    Ok(notify(cfg, &NotifyEvent::test()))
}

// --------------------------------------------------- HTTP client ----

#[derive(Clone, Debug, PartialEq)]
pub struct HttpUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String, // path + query, always starts with '/'
}

pub fn parse_http_url(url: &str) -> Result<HttpUrl, String> {
    let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(format!(
            "URLは http:// か https:// で始めてください: {}",
            mask_url(url)
        ));
    };
    if rest.contains([' ', '\r', '\n']) {
        return Err("URLに空白や改行は使えません".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    // Userinfo is refused: credentials belong in the dedicated
    // auth field, not embedded where logs might show them.
    if authority.contains('@') {
        return Err("URLにユーザー情報を埋め込まないでください（認証は専用欄へ）".into());
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        // [IPv6]:port
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| "IPv6アドレスの書式が不正です".to_string())?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| "ポートが不正です")?,
            None if tail.is_empty() => {
                if tls {
                    443
                } else {
                    80
                }
            }
            None => return Err("ホスト名が不正です".into()),
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                (h.to_string(), p.parse().map_err(|_| "ポートが不正です")?)
            }
            _ => (authority.to_string(), if tls { 443 } else { 80 }),
        }
    };
    if host.is_empty() || port == 0 {
        return Err("ホスト名/ポートが不正です".into());
    }
    Ok(HttpUrl {
        tls,
        host,
        port,
        path,
    })
}

fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addrs: Vec<std::net::SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS解決失敗 {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS解決失敗 {host}"));
    }
    let mut last_err = String::new();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout)).ok();
                stream.set_write_timeout(Some(timeout)).ok();
                stream.set_nodelay(true).ok();
                return Ok(stream);
            }
            Err(e) => last_err = format!("接続失敗 {host}:{port}: {e}"),
        }
    }
    Err(last_err)
}

/// HTTPS_PROXY CONNECT support, same environment contract as
/// ops.rs's downloader (which keeps its helpers private).
fn proxy_connect(host: &str, port: u16, timeout: Duration) -> Result<Option<TcpStream>, String> {
    let no_proxy = ["NO_PROXY", "no_proxy"].iter().any(|key| {
        std::env::var(key)
            .map(|value| {
                value.split(',').any(|entry| {
                    let entry = entry.trim().trim_start_matches('.');
                    entry == "*" || host == entry || host.ends_with(&format!(".{entry}"))
                })
            })
            .unwrap_or(false)
    });
    if no_proxy {
        return Ok(None);
    }
    let mut proxy_value: Option<String> = None;
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        if let Ok(value) = std::env::var(key) {
            if !value.trim().is_empty() {
                proxy_value = Some(value);
                break;
            }
        }
    }
    let Some(proxy_value) = proxy_value else {
        return Ok(None);
    };
    let rest = proxy_value
        .trim()
        .strip_prefix("http://")
        .ok_or("プロキシURLは http:// のみ対応です")?;
    let authority_full = rest.split('/').next().unwrap_or("");
    let (auth, authority) = match authority_full.rsplit_once('@') {
        Some((userinfo, authority)) => (
            Some(format!("Basic {}", base64_encode(userinfo.as_bytes()))),
            authority,
        ),
        None => (None, authority_full),
    };
    let (proxy_host, proxy_port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (
            h.to_string(),
            p.parse().map_err(|_| "プロキシポートが不正です")?,
        ),
        _ => (authority.to_string(), 3128),
    };
    let mut tcp = connect_tcp(&proxy_host, proxy_port, timeout)?;
    let auth_header = auth
        .map(|v| format!("Proxy-Authorization: {v}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth_header}Proxy-Connection: keep-alive\r\n\r\n"
    );
    tcp.write_all(req.as_bytes())
        .map_err(|e| format!("プロキシへのCONNECT送信失敗: {e}"))?;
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
    let status: u32 = String::from_utf8_lossy(&head)
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(format!(
            "プロキシCONNECT失敗（HTTP {status}、{host}:{port}）"
        ));
    }
    Ok(Some(tcp))
}

fn tls_client_config() -> std::sync::Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<std::sync::Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            // Same provider construction as tls.rs (the
            // plain builder() in ops.rs is deprecated).
            let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
            std::sync::Arc::new(
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                    .expect("TLS versions")
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        })
        .clone()
}

fn tls_wrap(
    tcp: TcpStream,
    host: &str,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, String> {
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("ホスト名が不正です: {e}"))?;
    let conn = rustls::ClientConnection::new(tls_client_config(), server_name)
        .map_err(|e| format!("TLS初期化失敗: {e}"))?;
    Ok(rustls::StreamOwned::new(conn, tcp))
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read(buf),
            Stream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.write(buf),
            Stream::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Stream::Plain(s) => s.flush(),
            Stream::Tls(s) => s.flush(),
        }
    }
}

/// Minimal HTTP/1.1 POST: returns the status code. Follows
/// 307/308 redirects (method/body preserved) up to 3 hops;
/// other redirects are reported, not silently turned into GET.
pub fn http_post_json(
    url: &str,
    body: &str,
    extra_headers: &[(String, String)],
) -> Result<u32, String> {
    let mut current = url.to_string();
    for _hop in 0..4 {
        let parsed = parse_http_url(&current)?;
        let timeout = Duration::from_secs(15);
        let tcp = if parsed.tls {
            match proxy_connect(&parsed.host, parsed.port, timeout)? {
                Some(tcp) => tcp,
                None => connect_tcp(&parsed.host, parsed.port, timeout)?,
            }
        } else {
            connect_tcp(&parsed.host, parsed.port, timeout)?
        };
        let mut stream = if parsed.tls {
            Stream::Tls(Box::new(tls_wrap(tcp, &parsed.host)?))
        } else {
            Stream::Plain(tcp)
        };
        let host_header = if parsed.host.contains(':') {
            format!("[{}]", parsed.host)
        } else {
            parsed.host.clone()
        };
        let mut req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: YadoOS/{}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n",
            parsed.path,
            host_header,
            state::VERSION,
            body.len()
        );
        for (name, value) in extra_headers {
            if name.contains(['\r', '\n', ':']) || value.contains(['\r', '\n']) {
                return Err("不正なHTTPヘッダです".into());
            }
            req.push_str(&format!("{name}: {value}\r\n"));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.write_all(body.as_bytes()))
            .map_err(|e| format!("リクエスト送信失敗: {e}"))?;
        // Read the response head (body is not needed beyond a
        // short error excerpt).
        let mut head = Vec::new();
        let mut buf = [0u8; 4096];
        while !head.ends_with(b"\r\n\r\n") && head.len() < 64 * 1024 {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => head.extend_from_slice(&buf[..n]),
                Err(e) => return Err(format!("応答読み取り失敗: {e}")),
            }
        }
        let head_text = String::from_utf8_lossy(&head).into_owned();
        let status: u32 = head_text
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if status == 307 || status == 308 {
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
            current = resolve_redirect(&parsed, &location)?;
            continue;
        }
        if status == 0 {
            return Err(format!("応答が不正です（{}）", mask_url(&current)));
        }
        return Ok(status);
    }
    Err("リダイレクトが多すぎます".into())
}

fn resolve_redirect(current: &HttpUrl, location: &str) -> Result<String, String> {
    if location.starts_with("http://") || location.starts_with("https://") {
        // Never downgrade an HTTPS webhook to cleartext.
        if current.tls && location.starts_with("http://") {
            return Err("HTTPSからHTTPへのリダイレクトは拒否しました".into());
        }
        Ok(location.to_string())
    } else if location.starts_with('/') {
        let scheme = if current.tls { "https" } else { "http" };
        let host = if current.host.contains(':') {
            format!("[{}]", current.host)
        } else {
            current.host.clone()
        };
        Ok(format!("{scheme}://{host}:{}{location}", current.port))
    } else {
        Err(format!("不正なリダイレクト: {location}"))
    }
}

pub fn webhook_payload(cfg: &NotifyConfig, event: &NotifyEvent) -> String {
    let hostname = settings::get().hostname;
    let text = format!(
        "[{}] {} - {}\n{}",
        event.level.to_uppercase(),
        hostname,
        event.title,
        event.message
    );
    match cfg.webhook_format.as_str() {
        "discord" => format!("{{\"content\":{}}}", json::quoted(&truncate_chars(&text, 1900))),
        "slack" => format!("{{\"text\":{}}}", json::quoted(&text)),
        _ => format!(
            "{{\"source\":\"yadoos\",\"hostname\":{},\"version\":{},\"event\":{},\"level\":{},\"title\":{},\"message\":{},\"unix\":{},\"time_jst\":{}}}",
            json::quoted(&hostname),
            json::quoted(state::VERSION),
            json::quoted(&event.kind),
            json::quoted(&event.level),
            json::quoted(&event.title),
            json::quoted(&event.message),
            event.unix,
            json::quoted(&state::fmt_jst(event.unix)),
        ),
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

pub fn send_webhook(cfg: &NotifyConfig, event: &NotifyEvent) -> Result<String, String> {
    let url = cfg.webhook_url.trim();
    let parsed = parse_http_url(url)?;
    let mut headers: Vec<(String, String)> = Vec::new();
    if !cfg.webhook_auth.trim().is_empty() {
        headers.push(("Authorization".into(), cfg.webhook_auth.trim().to_string()));
    }
    let status = http_post_json(url, &webhook_payload(cfg, event), &headers)?;
    if (200..300).contains(&status) {
        Ok(format!(
            "HTTP {status}（{}://{}）",
            if parsed.tls { "https" } else { "http" },
            parsed.host
        ))
    } else {
        Err(format!(
            "HTTP {status}（{}://{}、URLは秘匿のため表示しません）",
            if parsed.tls { "https" } else { "http" },
            parsed.host
        ))
    }
}

// --------------------------------------------------------- SMTP ----

fn smtp_read_reply(stream: &mut Stream) -> Result<(u32, String), String> {
    let mut text = String::new();
    let mut byte = [0u8; 1];
    loop {
        // Read one line at a time; multi-line replies use
        // "250-..." until a final "250 ..." line.
        let mut line = String::new();
        loop {
            let n = stream
                .read(&mut byte)
                .map_err(|e| format!("SMTP応答読み取り失敗: {e}"))?;
            if n == 0 {
                return Err("SMTP接続が切れました".into());
            }
            line.push(byte[0] as char);
            if line.ends_with("\r\n") || line.len() > 4096 {
                break;
            }
        }
        text.push_str(&line);
        if text.len() > 64 * 1024 {
            return Err("SMTP応答が大きすぎます".into());
        }
        let code: u32 = line.get(..3).and_then(|s| s.parse().ok()).unwrap_or(0);
        if line.as_bytes().get(3) == Some(&b' ') || line.len() <= 4 {
            return Ok((code, text));
        }
    }
}

fn smtp_expect(stream: &mut Stream, want: &[u32], what: &str) -> Result<String, String> {
    let (code, text) = smtp_read_reply(stream)?;
    if want.contains(&code) {
        Ok(text)
    } else {
        Err(format!(
            "SMTP {what} 失敗（{code}: {}）",
            text.trim().replace(['\r', '\n'], " ")
        ))
    }
}

fn smtp_cmd(stream: &mut Stream, cmd: &str, want: &[u32], what: &str) -> Result<String, String> {
    stream
        .write_all(format!("{cmd}\r\n").as_bytes())
        .map_err(|e| format!("SMTP送信失敗: {e}"))?;
    smtp_expect(stream, want, what)
}

/// RFC 2047 encoded-word for a Japanese subject.
fn encode_subject(subject: &str) -> String {
    if subject.is_ascii() {
        subject.replace(['\r', '\n'], " ")
    } else {
        format!(
            "=?UTF-8?B?{}?=",
            base64_encode(subject.replace(['\r', '\n'], " ").as_bytes())
        )
    }
}

pub fn smtp_message(cfg: &NotifyConfig, event: &NotifyEvent) -> String {
    let hostname = settings::get().hostname;
    let subject = format!("[YadoOS {hostname}] {}", event.title);
    let body = format!(
        "{}\n\nイベント: {} / レベル: {}\nホスト: {} (YadoOS v{})\n時刻: {} JST\n",
        event.message,
        event.kind,
        event.level,
        hostname,
        state::VERSION,
        state::fmt_jst(event.unix)
    );
    let encoded = base64_encode(body.as_bytes());
    let mut wrapped = String::new();
    let mut rest = encoded.as_str();
    while rest.len() > 76 {
        wrapped.push_str(&rest[..76]);
        wrapped.push_str("\r\n");
        rest = &rest[76..];
    }
    wrapped.push_str(rest);
    format!(
        "From: {}\r\nTo: {}\r\nSubject: {}\r\nDate: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\nX-YadoOS-Event: {}\r\n\r\n{}",
        cfg.smtp_from.trim(),
        cfg.smtp_to.trim(),
        encode_subject(&subject),
        rfc2822_date(event.unix),
        event.kind,
        wrapped
    )
}

fn rfc2822_date(unix: i64) -> String {
    // JST (+0900) date from fmt_jst parts; weekday from days.
    let jst = state::fmt_jst(unix);
    let days = (unix + 9 * 3600).div_euclid(86400);
    // 1970-01-01 was a Thursday.
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    let month: usize = jst.get(5..7).and_then(|s| s.parse().ok()).unwrap_or(1);
    let month_name = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][month.clamp(1, 12) - 1];
    format!(
        "{weekday}, {} {month_name} {} {} +0900",
        jst.get(8..10).unwrap_or("01"),
        jst.get(0..4).unwrap_or("1970"),
        jst.get(11..19).unwrap_or("00:00:00")
    )
}

pub fn send_smtp(cfg: &NotifyConfig, event: &NotifyEvent) -> Result<String, String> {
    cfg.validate()?;
    let host = cfg.smtp_host.trim().to_string();
    let port = cfg.smtp_effective_port();
    let timeout = Duration::from_secs(15);
    let tcp = connect_tcp(&host, port, timeout)?;
    let mut stream = if cfg.smtp_security == "tls" {
        Stream::Tls(Box::new(tls_wrap(tcp, &host)?))
    } else {
        Stream::Plain(tcp)
    };
    smtp_expect(&mut stream, &[220], "接続")?;
    let ehlo_name = settings::get().hostname;
    let ehlo = smtp_cmd(&mut stream, &format!("EHLO {ehlo_name}"), &[250], "EHLO")?;
    if cfg.smtp_security == "starttls" {
        if !ehlo.to_ascii_uppercase().contains("STARTTLS") {
            return Err(format!(
                "SMTPサーバー {host} がSTARTTLSに対応していません（tls/noneへの変更は内容を確認してから）"
            ));
        }
        smtp_cmd(&mut stream, "STARTTLS", &[220], "STARTTLS")?;
        let Stream::Plain(tcp) = stream else {
            return Err("SMTP内部エラー（STARTTLS状態）".into());
        };
        stream = Stream::Tls(Box::new(tls_wrap(tcp, &host)?));
        smtp_cmd(
            &mut stream,
            &format!("EHLO {ehlo_name}"),
            &[250],
            "EHLO(TLS後)",
        )?;
    }
    if !cfg.smtp_user.trim().is_empty() {
        // AUTH LOGIN (widely supported; only over TLS because
        // validate() refuses a password with security=none, and
        // a user without password is not a real credential).
        smtp_cmd(&mut stream, "AUTH LOGIN", &[334], "AUTH")?;
        smtp_cmd(
            &mut stream,
            &base64_encode(cfg.smtp_user.trim().as_bytes()),
            &[334],
            "AUTHユーザー名",
        )?;
        smtp_cmd(
            &mut stream,
            &base64_encode(cfg.smtp_password.as_bytes()),
            &[235],
            "AUTHパスワード",
        )?;
    }
    smtp_cmd(
        &mut stream,
        &format!("MAIL FROM:<{}>", cfg.smtp_from.trim()),
        &[250],
        "MAIL FROM",
    )?;
    for addr in cfg.smtp_to.split(',') {
        smtp_cmd(
            &mut stream,
            &format!("RCPT TO:<{}>", addr.trim()),
            &[250, 251],
            "RCPT TO",
        )?;
    }
    smtp_cmd(&mut stream, "DATA", &[354], "DATA")?;
    let message = smtp_message(cfg, event);
    // Dot-stuffing (base64 body cannot contain a leading dot,
    // but headers are operator-influenced; stay correct).
    let stuffed = message.replace("\r\n.", "\r\n..");
    stream
        .write_all(stuffed.as_bytes())
        .and_then(|_| stream.write_all(b"\r\n.\r\n"))
        .map_err(|e| format!("SMTP本文送信失敗: {e}"))?;
    smtp_expect(&mut stream, &[250], "本文")?;
    let _ = smtp_cmd(&mut stream, "QUIT", &[221], "QUIT");
    Ok(format!("{host}:{port} ({}) へ送信", cfg.smtp_security))
}

// ------------------------------------------------ external backup ----

/// External-backup configuration. Transport is a mounted
/// directory: either a USB/block device this module mounts
/// (`mode="usb"`, device name like "sdb1") or an already
/// mounted directory (`mode="dir"`, e.g. a future NFS/SMB
/// mount). See module docs for why NFS/SMB/SSH are not
/// implemented against the current image.
#[derive(Clone, Debug, PartialEq)]
pub struct ExtBackupConfig {
    pub enabled: bool,
    pub mode: String,       // "usb" | "dir"
    pub device: String,     // block device name for mode=usb ("sdb1")
    pub dir: String,        // destination directory for mode=dir
    pub subdir: String,     // folder created under the mount/dir
    pub keep: u32,          // generations per VM/config (0 = unlimited)
    pub after_backup: bool, // copy automatically after each backup
    pub include_config: bool,
}

impl Default for ExtBackupConfig {
    fn default() -> Self {
        ExtBackupConfig {
            enabled: false,
            mode: "usb".into(),
            device: String::new(),
            dir: String::new(),
            subdir: "yadoos-backups".into(),
            keep: 3,
            after_backup: true,
            include_config: true,
        }
    }
}

impl ExtBackupConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(self.mode.as_str(), "usb" | "dir") {
            return Err(format!(
                "外部バックアップ方式は usb/dir のどれかです: {}",
                self.mode
            ));
        }
        if self.keep > 100 {
            return Err("外部バックアップ保持数は0〜100にしてください（0=無制限）".into());
        }
        if !valid_subdir(&self.subdir) {
            return Err(format!(
                "外部バックアップのサブフォルダ名が不正です: {}（英数字・-・_・.のみ、..不可）",
                self.subdir
            ));
        }
        if self.mode == "usb" && !self.device.is_empty() && !valid_device_name(&self.device) {
            return Err(format!("デバイス名が不正です: {}", self.device));
        }
        if self.mode == "dir" && !self.dir.is_empty() {
            let dir = Path::new(&self.dir);
            if !dir.is_absolute() {
                return Err("外部バックアップ先は絶対パスで指定してください".into());
            }
            if self.dir.contains(['\r', '\n']) {
                return Err("外部バックアップ先に改行は使えません".into());
            }
        }
        if self.enabled {
            match self.mode.as_str() {
                "usb" if self.device.is_empty() => {
                    return Err("外部バックアップ用デバイスを選んでください".into())
                }
                "dir" if self.dir.is_empty() => {
                    return Err("外部バックアップ先フォルダを指定してください".into())
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn render_pairs(&self) -> Vec<(String, String)> {
        vec![
            ("extbackup_enabled".into(), bool01(self.enabled).into()),
            ("extbackup_mode".into(), self.mode.clone()),
            ("extbackup_device".into(), self.device.clone()),
            ("extbackup_dir".into(), pct_encode(&self.dir)),
            ("extbackup_subdir".into(), self.subdir.clone()),
            ("extbackup_keep".into(), self.keep.to_string()),
            (
                "extbackup_after_backup".into(),
                bool01(self.after_backup).into(),
            ),
            (
                "extbackup_include_config".into(),
                bool01(self.include_config).into(),
            ),
        ]
    }

    pub fn parse_pairs(get: &dyn Fn(&str) -> Option<String>) -> Result<ExtBackupConfig, String> {
        let mut cfg = ExtBackupConfig::default();
        if let Some(v) = get("extbackup_enabled") {
            cfg.enabled = parse_bool01(&v, "extbackup_enabled")?;
        }
        if let Some(v) = get("extbackup_mode") {
            cfg.mode = v;
        }
        if let Some(v) = get("extbackup_device") {
            cfg.device = v;
        }
        if let Some(v) = get("extbackup_dir") {
            cfg.dir = pct_decode(&v)?;
        }
        if let Some(v) = get("extbackup_subdir") {
            cfg.subdir = v;
        }
        if let Some(v) = get("extbackup_keep") {
            cfg.keep = v
                .parse()
                .map_err(|_| format!("extbackup_keep の値が不正です: {v}"))?;
        }
        if let Some(v) = get("extbackup_after_backup") {
            cfg.after_backup = parse_bool01(&v, "extbackup_after_backup")?;
        }
        if let Some(v) = get("extbackup_include_config") {
            cfg.include_config = parse_bool01(&v, "extbackup_include_config")?;
        }
        cfg.validate()?;
        Ok(cfg)
    }
}

fn valid_subdir(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.contains("..")
        && !s.starts_with('.')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Block device base name ("sdb1", "nvme0n1p2", "mmcblk0p1").
/// No slashes: the path is always constructed as /dev/<name>.
pub fn valid_device_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with("loop")
        && !name.starts_with("ram")
        && !name.starts_with("dm-")
        && !name.starts_with("zram")
}

#[derive(Clone, Debug)]
pub struct ExtCandidate {
    pub device: String, // "sdb1"
    pub label: String,
    pub fstype: String, // ext4 | exfat | ntfs3 | vfat
    pub size_bytes: u64,
    pub removable: bool,
    pub usb: bool,
    pub mounted_at: String, // "" = not mounted
}

/// Filesystems the current image can mount read/write for
/// external backup. vfat is included with a warning: a single
/// backup archive over 4GiB cannot be stored on FAT32.
pub const EXT_FSTYPES: &[&str] = &["ext4", "exfat", "ntfs3", "vfat"];

fn mounted_at(device: &str) -> String {
    let dev_path = format!("/dev/{device}");
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        if let (Some(src), Some(dst)) = (fields.next(), fields.next()) {
            if src == dev_path {
                return dst.replace("\\040", " ");
            }
        }
    }
    String::new()
}

/// Candidate external-backup devices: block devices with a
/// supported filesystem, excluding the YadoOS ESP/data
/// partitions themselves.
pub fn list_ext_candidates() -> Vec<ExtCandidate> {
    let mut out = Vec::new();
    for (name, _path, label, fstype) in sys::scan_block_labels_pub() {
        if !EXT_FSTYPES.contains(&fstype) {
            continue;
        }
        if label == sys::DATA_LABEL || label == sys::ESP_LABEL {
            continue;
        }
        if !valid_device_name(&name) {
            continue;
        }
        let size_bytes = std::fs::read_to_string(format!("/sys/class/block/{name}/size"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|sectors| sectors * 512)
            .unwrap_or(0);
        let removable = std::fs::read_to_string(format!("/sys/class/block/{name}/removable"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let usb = std::fs::canonicalize(format!("/sys/class/block/{name}/device"))
            .map(|p| p.to_string_lossy().contains("/usb"))
            .unwrap_or(false);
        out.push(ExtCandidate {
            mounted_at: mounted_at(&name),
            device: name,
            label,
            fstype: fstype.to_string(),
            size_bytes,
            removable,
            usb,
        });
    }
    out.sort_by(|a, b| a.device.cmp(&b.device));
    out
}

pub const EXT_MOUNT_POINT: &str = "/mnt/yadoos-extbackup";

/// A mounted external device. Unmount is explicit; dropping
/// without unmounting leaves it mounted (the copy wrapper
/// always unmounts, including on error).
pub struct ExtMount {
    pub device: String,
    pub fstype: String,
    pub mount_point: PathBuf,
}

impl ExtMount {
    pub fn unmount(self) -> Result<String, String> {
        sys::sync_disks();
        sys::umount_fs(&self.mount_point.to_string_lossy())?;
        Ok(format!(
            "/dev/{} をアンマウントしました（取り外せます）",
            self.device
        ))
    }
}

/// Mount an external-backup device read/write. Refuses the
/// YadoOS data/ESP partitions, unsupported filesystems, and
/// devices that are already mounted elsewhere.
pub fn mount_ext_device(device: &str) -> Result<ExtMount, String> {
    if !valid_device_name(device) {
        return Err(format!("デバイス名が不正です: {device}"));
    }
    let candidate = list_ext_candidates()
        .into_iter()
        .find(|c| c.device == device)
        .ok_or_else(|| {
            format!(
                "/dev/{device} は外部バックアップ先として使えません（対応FS: {}。YadoOSのデータ/ESPパーティションは除外されます）",
                EXT_FSTYPES.join("/")
            )
        })?;
    if !candidate.mounted_at.is_empty() {
        return Err(format!(
            "/dev/{device} は既に {} にマウントされています",
            candidate.mounted_at
        ));
    }
    // Load the filesystem module (seeded in the image; a no-op
    // when already loaded / built-in).
    sys::load_module_named(&candidate.fstype);
    if candidate.fstype == "vfat" {
        for m in ["nls_cp437", "nls_iso8859_1", "nls_utf8"] {
            sys::load_module_named(m);
        }
    }
    let mount_point = PathBuf::from(EXT_MOUNT_POINT);
    std::fs::create_dir_all(&mount_point).map_err(|e| format!("マウントポイント作成失敗: {e}"))?;
    if !mounted_at(device).is_empty() {
        return Err(format!("/dev/{device} は既にマウントされています"));
    }
    let data: Option<&str> = match candidate.fstype.as_str() {
        "vfat" => Some("iocharset=utf8,shortname=mixed"),
        "exfat" => Some("iocharset=utf8"),
        _ => None,
    };
    let flags = sys::MS_NOSUID | sys::MS_NODEV | sys::MS_NOEXEC;
    if !sys::mount_fs(
        &format!("/dev/{device}"),
        EXT_MOUNT_POINT,
        &candidate.fstype,
        flags,
        data,
    ) {
        return Err(format!(
            "/dev/{device}（{}）のマウントに失敗しました。ファイルシステムが壊れている、または読み取り専用になっている可能性があります",
            candidate.fstype
        ));
    }
    state::log_line(format!(
        "[extbackup] /dev/{device}（{}、ラベル「{}」）を {EXT_MOUNT_POINT} にマウントしました",
        candidate.fstype, candidate.label
    ));
    Ok(ExtMount {
        device: device.to_string(),
        fstype: candidate.fstype,
        mount_point,
    })
}

#[derive(Clone, Debug, Default)]
pub struct ExtCopyReport {
    pub copied: Vec<String>,
    pub skipped: Vec<String>, // already present and verified
    pub pruned: Vec<String>,
    pub bytes_copied: u64,
    pub errors: Vec<String>,
}

impl ExtCopyReport {
    pub fn summary(&self) -> String {
        format!(
            "外部バックアップ: コピー{}件（{}）、検証済みスキップ{}件、世代整理{}件、エラー{}件",
            self.copied.len(),
            vm::fmt_bytes(self.bytes_copied),
            self.skipped.len(),
            self.pruned.len(),
            self.errors.len()
        )
    }
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
}

fn backup_prefix(name: &str) -> String {
    // "vm101-....yadobak.tar" -> "vm101", "config-..." -> "config"
    name.split('-').next().unwrap_or("").to_string()
}

/// Copy backup archives from `<data>/backups` to `dest_dir`
/// (created if needed), verifying SHA-256 of every copy and
/// writing a `<name>.sha256` sidecar, then prune generations
/// per VM/config to `keep` newest (0 = unlimited). Only files
/// matching `backup::valid_backup_name` are ever copied or
/// deleted; other files in the destination are untouched.
///
/// Safety: refuses a destination inside the data directory
/// (same-disk "external" backup is a lie) or the filesystem
/// root. `names` limits the copy set (None = all backups,
/// config archives excluded when `include_config` is false).
pub fn copy_backups_to_dir(
    data_dir: &Path,
    dest_dir: &Path,
    keep: u32,
    include_config: bool,
    names: Option<&[String]>,
) -> Result<ExtCopyReport, String> {
    let src_dir = data_dir.join("backups");
    std::fs::create_dir_all(dest_dir).map_err(|e| {
        format!(
            "外部バックアップ先を作成できません {}: {e}",
            dest_dir.display()
        )
    })?;
    let dest_canon = dest_dir
        .canonicalize()
        .map_err(|e| format!("外部バックアップ先を確認できません: {e}"))?;
    if dest_canon == Path::new("/") {
        return Err("外部バックアップ先にルートフォルダは指定できません".into());
    }
    if let Ok(data_canon) = data_dir.canonicalize() {
        if dest_canon.starts_with(&data_canon) {
            return Err(
                "外部バックアップ先がデータパーティション内です（同じディスクへのコピーは外部バックアップになりません）"
                    .into(),
            );
        }
    }
    if let Ok(src_canon) = src_dir.canonicalize() {
        if dest_canon == src_canon {
            return Err("外部バックアップ先がバックアップ元と同じです".into());
        }
    }

    // Select sources.
    let mut sources: Vec<(String, PathBuf, u64)> = Vec::new();
    match names {
        Some(names) => {
            for name in names {
                if !backup::valid_backup_name(name) {
                    return Err(format!("バックアップ名が不正です: {name}"));
                }
                let path = src_dir.join(name);
                let bytes = std::fs::metadata(&path)
                    .map(|m| m.len())
                    .map_err(|_| format!("バックアップ {name} がありません"))?;
                sources.push((name.clone(), path, bytes));
            }
        }
        None => {
            // List the given data dir directly (not
            // backup::list_backups, which reads the global
            // data dir): the caller may be copying from a
            // restored / alternate tree.
            if let Ok(entries) = std::fs::read_dir(&src_dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !backup::valid_backup_name(&name) {
                        continue;
                    }
                    if !include_config && name.starts_with("config-") {
                        continue;
                    }
                    let bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    sources.push((name.clone(), src_dir.join(&name), bytes));
                }
            }
        }
    }
    sources.sort();

    // Free-space precheck for what actually needs copying is
    // done per file below (skips are free); a coarse total
    // check here gives a clear early error.
    let free = vm::statvfs_free_bytes(dest_dir);
    let total: u64 = sources.iter().map(|(_, _, b)| *b).sum();
    if free > 0 && total > free {
        // Some may already exist at the destination; only fail
        // early when even the missing part cannot fit. The
        // per-file check below is authoritative.
        let missing: u64 = sources
            .iter()
            .filter(|(name, _, bytes)| {
                std::fs::metadata(dest_dir.join(name))
                    .map(|m| m.len() != *bytes)
                    .unwrap_or(true)
            })
            .map(|(_, _, b)| *b)
            .sum();
        if missing > free {
            return Err(format!(
                "外部バックアップ先の空き容量不足です（必要 {}、空き {}）",
                vm::fmt_bytes(missing),
                vm::fmt_bytes(free)
            ));
        }
    }

    let mut report = ExtCopyReport::default();
    for (name, src, bytes) in &sources {
        match copy_one_backup(src, dest_dir, name, *bytes) {
            Ok(true) => {
                report.copied.push(name.clone());
                report.bytes_copied += bytes;
            }
            Ok(false) => report.skipped.push(name.clone()),
            Err(e) => report.errors.push(format!("{name}: {e}")),
        }
    }

    // Generation pruning per prefix, newest by mtime then name.
    if keep > 0 {
        let mut by_prefix: BTreeMap<String, Vec<(i64, String)>> = BTreeMap::new();
        if let Ok(entries) = std::fs::read_dir(dest_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !backup::valid_backup_name(&name) {
                    continue;
                }
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                by_prefix
                    .entry(backup_prefix(&name))
                    .or_default()
                    .push((mtime, name));
            }
        }
        for (_prefix, mut files) in by_prefix {
            files.sort_by(|a, b| b.cmp(a));
            for (_mtime, name) in files.into_iter().skip(keep as usize) {
                // Never prune a file copied in this run, even if
                // mtime ordering looks odd (clock skew on USB).
                if report.copied.contains(&name) {
                    continue;
                }
                if std::fs::remove_file(dest_dir.join(&name)).is_ok() {
                    let _ = std::fs::remove_file(dest_dir.join(format!("{name}.sha256")));
                    report.pruned.push(name);
                }
            }
        }
    }
    sys::sync_disks();
    state::log_line(format!("[extbackup] {}", report.summary()));
    for error in &report.errors {
        state::log_line(format!("[extbackup] エラー: {error}"));
    }
    Ok(report)
}

/// Copy one archive; Ok(true)=copied, Ok(false)=already there
/// and verified against its sidecar.
fn copy_one_backup(src: &Path, dest_dir: &Path, name: &str, bytes: u64) -> Result<bool, String> {
    let dest = dest_dir.join(name);
    let sidecar = dest_dir.join(format!("{name}.sha256"));
    let src_sha = ops::sha256_file(src)?;
    if let Ok(meta) = std::fs::metadata(&dest) {
        if meta.len() == bytes {
            // Verify the existing copy itself, not just its
            // sidecar: a same-size corruption on the external
            // device must be detected and re-copied. This
            // reads the destination archive each run; that is
            // the price of calling the copy "verified".
            if ops::sha256_file(&dest)
                .map(|s| s == src_sha)
                .unwrap_or(false)
            {
                let _ = std::fs::write(&sidecar, format!("{src_sha}  {name}\n"));
                return Ok(false);
            }
        }
    }
    let free = vm::statvfs_free_bytes(dest_dir);
    if free > 0 && bytes > free {
        return Err(format!(
            "空き容量不足です（必要 {}、空き {}）",
            vm::fmt_bytes(bytes),
            vm::fmt_bytes(free)
        ));
    }
    let part = dest_dir.join(format!(".{name}.part"));
    let result = (|| -> Result<(), String> {
        let mut input =
            std::fs::File::open(src).map_err(|e| format!("元ファイルを開けません: {e}"))?;
        let mut output =
            std::fs::File::create(&part).map_err(|e| format!("コピー先を作成できません: {e}"))?;
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            let n = input
                .read(&mut buf)
                .map_err(|e| format!("読み取り失敗: {e}"))?;
            if n == 0 {
                break;
            }
            output
                .write_all(&buf[..n])
                .map_err(|e| format!("書き込み失敗: {e}"))?;
        }
        output.sync_all().map_err(|e| format!("同期失敗: {e}"))?;
        drop(output);
        // Verify what actually landed on the external device
        // (USB write errors / FAT32 4GiB truncation surface here).
        let copied_sha = ops::sha256_file(&part)?;
        if copied_sha != src_sha {
            return Err(
                "コピー後のSHA-256が一致しません（外部デバイスの書き込み不良、またはFAT32の4GiB制限の可能性があります。exFAT/ext4を推奨します）"
                    .into(),
            );
        }
        std::fs::rename(&part, &dest).map_err(|e| format!("配置失敗: {e}"))?;
        std::fs::write(&sidecar, format!("{src_sha}  {name}\n"))
            .map_err(|e| format!("チェックサム書き込み失敗: {e}"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    result.map(|_| true)
}

/// Run the configured external backup end to end: mount (usb
/// mode), copy into `<mount>/<subdir>`, always unmount.
/// Blocking; call from a worker thread.
pub fn run_ext_backup(
    cfg: &ExtBackupConfig,
    names: Option<&[String]>,
) -> Result<ExtCopyReport, String> {
    cfg.validate()?;
    if !cfg.enabled && names.is_none() {
        return Err("外部バックアップが無効です".into());
    }
    match cfg.mode.as_str() {
        "dir" => {
            let dest = Path::new(&cfg.dir).join(&cfg.subdir);
            copy_backups_to_dir(&vm::data_dir(), &dest, cfg.keep, cfg.include_config, names)
        }
        _ => {
            let mount = mount_ext_device(&cfg.device)?;
            let dest = mount.mount_point.join(&cfg.subdir);
            let result =
                copy_backups_to_dir(&vm::data_dir(), &dest, cfg.keep, cfg.include_config, names);
            let unmount = mount.unmount();
            match (result, unmount) {
                (Ok(report), Ok(_)) => Ok(report),
                (Ok(report), Err(e)) => {
                    let mut report = report;
                    report.errors.push(format!("アンマウント失敗: {e}"));
                    Ok(report)
                }
                (Err(e), _) => Err(e),
            }
        }
    }
}

/// List external copies already at a destination directory
/// (for UI display / restore-from-external candidates).
pub fn list_ext_backups(dest_dir: &Path) -> Vec<(String, u64, bool)> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dest_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !backup::valid_backup_name(&name) {
                continue;
            }
            let bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let has_sidecar = dest_dir.join(format!("{name}.sha256")).exists();
            out.push((name, bytes, has_sidecar));
        }
    }
    out.sort_by(|a, b| b.0.cmp(&a.0));
    out
}

// ------------------------------------------------- history graphs ----

#[derive(Clone, Debug, PartialEq)]
pub struct HistoryConfig {
    pub enabled: bool,
    pub interval_secs: u32, // sampling interval
    pub keep_days: u32,     // total retention
}

impl Default for HistoryConfig {
    fn default() -> Self {
        HistoryConfig {
            enabled: true,
            interval_secs: 60,
            keep_days: 7,
        }
    }
}

impl HistoryConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(10..=3600).contains(&self.interval_secs) {
            return Err("履歴の記録間隔は10〜3600秒にしてください".into());
        }
        if !(1..=90).contains(&self.keep_days) {
            return Err("履歴の保持期間は1〜90日にしてください".into());
        }
        Ok(())
    }
    pub fn render_pairs(&self) -> Vec<(String, String)> {
        vec![
            ("history_enabled".into(), bool01(self.enabled).into()),
            (
                "history_interval_secs".into(),
                self.interval_secs.to_string(),
            ),
            ("history_keep_days".into(), self.keep_days.to_string()),
        ]
    }
    pub fn parse_pairs(get: &dyn Fn(&str) -> Option<String>) -> Result<HistoryConfig, String> {
        let mut cfg = HistoryConfig::default();
        if let Some(v) = get("history_enabled") {
            cfg.enabled = parse_bool01(&v, "history_enabled")?;
        }
        if let Some(v) = get("history_interval_secs") {
            cfg.interval_secs = v
                .parse()
                .map_err(|_| format!("history_interval_secs の値が不正です: {v}"))?;
        }
        if let Some(v) = get("history_keep_days") {
            cfg.keep_days = v
                .parse()
                .map_err(|_| format!("history_keep_days の値が不正です: {v}"))?;
        }
        cfg.validate()?;
        Ok(cfg)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct VmSample {
    pub id: u32,
    pub cpu_pct: Option<f64>, // % of one host core (can exceed 100)
    pub rss_mib: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct HistorySample {
    pub unix: i64,
    pub cpu_pct: Option<f64>, // host busy %
    pub mem_used_pct: f64,
    pub data_used_pct: f64,
    pub load1: f64,
    pub temp_max_c: Option<f64>,
    pub vms_running: u32,
    pub vms_total: u32,
    pub net_rx_bytes: u64, // cumulative, physical NICs + bridges
    pub net_tx_bytes: u64,
    pub vms: Vec<VmSample>,
}

impl HistorySample {
    /// One TSV line: unix, cpu, mem, data, load, temp,
    /// running, total, rx, tx, vm-part (`id:cpu:rss;...`).
    /// `-` marks a missing optional value.
    pub fn render_line(&self) -> String {
        let opt = |v: Option<f64>| match v {
            Some(v) => format!("{v:.1}"),
            None => "-".to_string(),
        };
        let vm_part = self
            .vms
            .iter()
            .map(|v| format!("{}:{}:{}", v.id, opt(v.cpu_pct), v.rss_mib))
            .collect::<Vec<_>>()
            .join(";");
        format!(
            "{}\t{}\t{:.1}\t{:.1}\t{:.2}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.unix,
            opt(self.cpu_pct),
            self.mem_used_pct,
            self.data_used_pct,
            self.load1,
            opt(self.temp_max_c),
            self.vms_running,
            self.vms_total,
            self.net_rx_bytes,
            self.net_tx_bytes,
            vm_part
        )
    }

    pub fn parse_line(line: &str) -> Option<HistorySample> {
        let f: Vec<&str> = line.trim().split('\t').collect();
        if f.len() < 10 {
            return None;
        }
        let opt = |s: &str| -> Option<f64> {
            if s == "-" {
                None
            } else {
                s.parse().ok()
            }
        };
        let mut vms = Vec::new();
        if f.len() >= 11 {
            for part in f[10].split(';').filter(|p| !p.is_empty()) {
                let cols: Vec<&str> = part.split(':').collect();
                if cols.len() == 3 {
                    if let (Ok(id), Ok(rss)) = (cols[0].parse::<u32>(), cols[2].parse::<u64>()) {
                        vms.push(VmSample {
                            id,
                            cpu_pct: opt(cols[1]),
                            rss_mib: rss,
                        });
                    }
                }
            }
        }
        Some(HistorySample {
            unix: f[0].parse().ok()?,
            cpu_pct: opt(f[1]),
            mem_used_pct: f[2].parse().ok()?,
            data_used_pct: f[3].parse().ok()?,
            load1: f[4].parse().ok()?,
            temp_max_c: opt(f[5]),
            vms_running: f[6].parse().ok()?,
            vms_total: f[7].parse().ok()?,
            net_rx_bytes: f[8].parse().ok()?,
            net_tx_bytes: f[9].parse().ok()?,
            vms,
        })
    }
}

pub fn history_path(data_dir: &Path) -> PathBuf {
    data_dir.join("metrics-history.tsv")
}

pub fn load_history(data_dir: &Path) -> Vec<HistorySample> {
    let text = std::fs::read_to_string(history_path(data_dir)).unwrap_or_default();
    let mut samples: Vec<HistorySample> = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(HistorySample::parse_line)
        .collect();
    samples.sort_by_key(|s| s.unix);
    samples
}

/// Retention + downsampling policy (pure):
/// - samples older than `keep_days` are dropped
/// - samples from the last 24h stay at full resolution
/// - older samples are averaged into 10-minute buckets
///   (net counters take the bucket's last value, temp the max)
pub fn downsample_history(
    samples: &[HistorySample],
    now: i64,
    keep_days: u32,
) -> Vec<HistorySample> {
    let cutoff = now - keep_days as i64 * 86400;
    let raw_from = now - 86400;
    let mut out: Vec<HistorySample> = Vec::new();
    let mut bucket: Vec<&HistorySample> = Vec::new();
    let mut bucket_start: Option<i64> = None;
    let flush = |bucket: &mut Vec<&HistorySample>, out: &mut Vec<HistorySample>| {
        if bucket.is_empty() {
            return;
        }
        out.push(average_samples(bucket));
        bucket.clear();
    };
    for sample in samples
        .iter()
        .filter(|s| s.unix >= cutoff && s.unix <= now + 300)
    {
        if sample.unix >= raw_from {
            flush(&mut bucket, &mut out);
            bucket_start = None;
            out.push(sample.clone());
        } else {
            let start = sample.unix.div_euclid(600) * 600;
            if bucket_start != Some(start) {
                flush(&mut bucket, &mut out);
                bucket_start = Some(start);
            }
            bucket.push(sample);
        }
    }
    flush(&mut bucket, &mut out);
    out.sort_by_key(|s| s.unix);
    // De-duplicate identical timestamps (clock steps / restarts
    // re-recording the same minute): keep the last.
    out.dedup_by(|a, b| {
        if a.unix == b.unix {
            *b = a.clone();
            true
        } else {
            false
        }
    });
    out
}

fn average_samples(samples: &[&HistorySample]) -> HistorySample {
    let n = samples.len() as f64;
    let avg_opt = |get: &dyn Fn(&HistorySample) -> Option<f64>| -> Option<f64> {
        let values: Vec<f64> = samples.iter().filter_map(|s| get(s)).collect();
        if values.is_empty() {
            None
        } else {
            Some(values.iter().sum::<f64>() / values.len() as f64)
        }
    };
    let last = samples[samples.len() - 1];
    // Per-VM averages over the bucket (VMs present in any sample).
    let mut vm_ids: Vec<u32> = Vec::new();
    for s in samples {
        for v in &s.vms {
            if !vm_ids.contains(&v.id) {
                vm_ids.push(v.id);
            }
        }
    }
    vm_ids.sort();
    let vms = vm_ids
        .iter()
        .map(|id| {
            let present: Vec<&VmSample> = samples
                .iter()
                .flat_map(|s| s.vms.iter())
                .filter(|v| v.id == *id)
                .collect();
            let cpus: Vec<f64> = present.iter().filter_map(|v| v.cpu_pct).collect();
            VmSample {
                id: *id,
                cpu_pct: if cpus.is_empty() {
                    None
                } else {
                    Some(cpus.iter().sum::<f64>() / cpus.len() as f64)
                },
                rss_mib: present.iter().map(|v| v.rss_mib).sum::<u64>()
                    / present.len().max(1) as u64,
            }
        })
        .collect();
    HistorySample {
        unix: samples[0].unix.div_euclid(600) * 600,
        cpu_pct: avg_opt(&|s| s.cpu_pct),
        mem_used_pct: samples.iter().map(|s| s.mem_used_pct).sum::<f64>() / n,
        data_used_pct: samples.iter().map(|s| s.data_used_pct).sum::<f64>() / n,
        load1: samples.iter().map(|s| s.load1).sum::<f64>() / n,
        temp_max_c: samples
            .iter()
            .filter_map(|s| s.temp_max_c)
            .fold(None, |acc: Option<f64>, t| {
                Some(acc.map(|a| a.max(t)).unwrap_or(t))
            }),
        vms_running: last.vms_running,
        vms_total: last.vms_total,
        net_rx_bytes: last.net_rx_bytes,
        net_tx_bytes: last.net_tx_bytes,
        vms,
    }
}

/// Append one sample and rewrite the history file with
/// retention/downsampling applied. The file stays bounded
/// (~1440 raw + ~864 bucketed lines at defaults), so a full
/// atomic rewrite each interval is cheap and crash-safe.
pub fn record_history_sample(
    data_dir: &Path,
    sample: HistorySample,
    cfg: &HistoryConfig,
) -> Result<usize, String> {
    let mut samples = load_history(data_dir);
    samples.push(sample);
    let now = state::unix_now();
    let kept = downsample_history(&samples, now, cfg.keep_days);
    let mut text = String::from(
        "# YadoOS metrics history: unix cpu% mem% data% load1 tempC running total net_rx net_tx vms(id:cpu%:rssMiB;...)\n",
    );
    for s in &kept {
        text.push_str(&s.render_line());
        text.push('\n');
    }
    write_atomic(&history_path(data_dir), text.as_bytes())?;
    Ok(kept.len())
}

/// JSON for charting: host series plus per-VM series.
/// `from_unix`/`to_unix` filter inclusively (0 = unbounded).
pub fn history_json(samples: &[HistorySample], from_unix: i64, to_unix: i64) -> String {
    let selected: Vec<&HistorySample> = samples
        .iter()
        .filter(|s| (from_unix == 0 || s.unix >= from_unix) && (to_unix == 0 || s.unix <= to_unix))
        .collect();
    let num = |v: Option<f64>| match v {
        Some(v) => format!("{v:.1}"),
        None => "null".to_string(),
    };
    let mut out = String::from("{\"samples\":[");
    for (i, s) in selected.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"t\":{},\"cpu\":{},\"mem\":{:.1},\"data\":{:.1},\"load\":{:.2},\"temp\":{},\"running\":{},\"total\":{},\"rx\":{},\"tx\":{}}}",
            s.unix,
            num(s.cpu_pct),
            s.mem_used_pct,
            s.data_used_pct,
            s.load1,
            num(s.temp_max_c),
            s.vms_running,
            s.vms_total,
            s.net_rx_bytes,
            s.net_tx_bytes
        ));
    }
    out.push_str("],\"vms\":{");
    let mut vm_ids: Vec<u32> = Vec::new();
    for s in &selected {
        for v in &s.vms {
            if !vm_ids.contains(&v.id) {
                vm_ids.push(v.id);
            }
        }
    }
    vm_ids.sort();
    for (i, id) in vm_ids.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!("\"{id}\":["));
        let mut first = true;
        for s in &selected {
            if let Some(v) = s.vms.iter().find(|v| v.id == *id) {
                if !first {
                    out.push(',');
                }
                first = false;
                out.push_str(&format!(
                    "{{\"t\":{},\"cpu\":{},\"rss_mib\":{}}}",
                    s.unix,
                    num(v.cpu_pct),
                    v.rss_mib
                ));
            }
        }
        out.push(']');
    }
    out.push_str("}}");
    out
}

// ------------------------------------------------------ sampler ----

/// (total, idle) jiffies from a /proc/stat "cpu" line.
pub fn parse_proc_stat_cpu(text: &str) -> Option<(u64, u64)> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("cpu ") {
            let v: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|n| n.parse().ok())
                .collect();
            if v.len() >= 5 {
                // guest fields already counted in user/nice.
                return Some((v[..8.min(v.len())].iter().sum(), v[3] + v[4]));
            }
        }
    }
    None
}

pub fn cpu_busy_pct(prev: (u64, u64), cur: (u64, u64)) -> Option<f64> {
    let total_delta = cur.0.checked_sub(prev.0)?;
    let idle_delta = cur.1.checked_sub(prev.1)?;
    if total_delta == 0 {
        return None;
    }
    let busy = total_delta.saturating_sub(idle_delta);
    Some((busy as f64 * 100.0 / total_delta as f64).clamp(0.0, 100.0))
}

/// Aggregate rx/tx bytes from /proc/net/dev, excluding
/// loopback and guest taps (tap traffic would double-count
/// bridge traffic).
pub fn parse_net_dev(text: &str) -> (u64, u64) {
    let (mut rx, mut tx) = (0u64, 0u64);
    for line in text.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name == "lo" || name.starts_with("tap") {
            continue;
        }
        let fields: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|n| n.parse().ok())
            .collect();
        if fields.len() >= 16 {
            rx += fields[0];
            tx += fields[8];
        }
    }
    (rx, tx)
}

/// utime+stime jiffies from /proc/<pid>/stat. The comm field
/// may contain spaces/parentheses, so parse after the last ')'.
pub fn parse_pid_jiffies(text: &str) -> Option<u64> {
    let rest = text.rsplit_once(')')?.1;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After comm: state is field 3 overall, so utime (14) is
    // index 11 here and stime (15) is index 12.
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some(utime + stime)
}

pub fn parse_pid_rss_mib(text: &str) -> u64 {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(kib) = rest
                .split_whitespace()
                .next()
                .and_then(|n| n.parse::<u64>().ok())
            {
                return kib / 1024;
            }
        }
    }
    0
}

/// Stateful sampler: CPU percentages need the previous
/// counters, so one sampler lives in the background loop.
#[derive(Default)]
pub struct MetricsSampler {
    prev_cpu: Option<(u64, u64)>,
    prev_vm_jiffies: HashMap<u32, (u64, i64)>, // vm id -> (jiffies, unix)
}

impl MetricsSampler {
    pub fn new() -> MetricsSampler {
        MetricsSampler::default()
    }

    pub fn sample_now(&mut self) -> HistorySample {
        let now = state::unix_now();
        let info = vm::host_info();
        let health = ops::host_health();
        let statuses = vm::statuses();

        let cpu_counters =
            parse_proc_stat_cpu(&std::fs::read_to_string("/proc/stat").unwrap_or_default());
        let cpu_pct = match (self.prev_cpu, cpu_counters) {
            (Some(prev), Some(cur)) => cpu_busy_pct(prev, cur),
            _ => None,
        };
        if cpu_counters.is_some() {
            self.prev_cpu = cpu_counters;
        }

        let mem_used_pct = if info.mem_total_mib > 0 {
            (info.mem_total_mib.saturating_sub(info.mem_available_mib)) as f64 * 100.0
                / info.mem_total_mib as f64
        } else {
            0.0
        };
        let data_used_pct = if info.data_total_bytes > 0 {
            (info.data_total_bytes.saturating_sub(info.data_free_bytes)) as f64 * 100.0
                / info.data_total_bytes as f64
        } else {
            0.0
        };
        let (net_rx_bytes, net_tx_bytes) =
            parse_net_dev(&std::fs::read_to_string("/proc/net/dev").unwrap_or_default());

        // USER_HZ is 100 on Linux x86_64/arm64 in practice.
        const USER_HZ: f64 = 100.0;
        let mut vms = Vec::new();
        let mut seen: HashSet<u32> = HashSet::new();
        for st in &statuses {
            if !st.running {
                continue;
            }
            seen.insert(st.def.id);
            let (cpu_pct, rss_mib) = match st.pid {
                Some(pid) => {
                    let jiffies = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                        .ok()
                        .and_then(|t| parse_pid_jiffies(&t));
                    let rss = std::fs::read_to_string(format!("/proc/{pid}/status"))
                        .map(|t| parse_pid_rss_mib(&t))
                        .unwrap_or(0);
                    let cpu = match (jiffies, self.prev_vm_jiffies.get(&st.def.id)) {
                        (Some(cur), Some(&(prev, prev_unix))) if now > prev_unix => {
                            let delta = cur.saturating_sub(prev) as f64;
                            Some(delta / USER_HZ / (now - prev_unix) as f64 * 100.0)
                        }
                        _ => None,
                    };
                    if let Some(cur) = jiffies {
                        self.prev_vm_jiffies.insert(st.def.id, (cur, now));
                    }
                    (cpu, rss)
                }
                None => (None, 0),
            };
            vms.push(VmSample {
                id: st.def.id,
                cpu_pct,
                rss_mib,
            });
        }
        self.prev_vm_jiffies.retain(|id, _| seen.contains(id));

        HistorySample {
            unix: now,
            cpu_pct,
            mem_used_pct,
            data_used_pct,
            load1: info.load1,
            temp_max_c: health
                .temps
                .iter()
                .map(|(_, t)| *t)
                .fold(None, |acc: Option<f64>, t| {
                    Some(acc.map(|a| a.max(t)).unwrap_or(t))
                }),
            vms_running: statuses.iter().filter(|s| s.running).count() as u32,
            vms_total: statuses.len() as u32,
            net_rx_bytes,
            net_tx_bytes,
            vms,
        }
    }
}

/// Background history loop. Spawn once from main (wiring);
/// reads the config through the supplied closure each cycle
/// so settings changes apply without a restart.
pub fn spawn_history_loop(config: fn() -> HistoryConfig) {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return;
    }
    std::thread::spawn(move || {
        let mut sampler = MetricsSampler::new();
        // Prime the CPU counters so the first recorded sample
        // already has a percentage.
        let _ = sampler.sample_now();
        loop {
            let cfg = config();
            let interval = cfg.interval_secs.clamp(10, 3600);
            std::thread::sleep(Duration::from_secs(interval as u64));
            if !cfg.enabled {
                continue;
            }
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let sample = sampler.sample_now();
                record_history_sample(&vm::data_dir(), sample, &cfg)
            }));
            match result {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => state::log_line(format!("[history] 記録失敗: {e}")),
                Err(_) => state::log_line("[history] 記録がパニックしました（継続します）"),
            }
        }
    });
}

// -------------------------------------------------- VM firewall ----
//
// Design (must not break current behaviour):
// - Default policy is accept in every chain; only explicitly
//   listed rules are emitted. An empty rule set renders empty
//   accept-policy tables, i.e. exactly today's behaviour.
// - Rules attach by TAP interface name (`tap<vm>-<nic>`, see
//   hostdev::tap_name), so they apply to bridged NICs whether
//   or not the VM is currently running, and survive VM
//   restarts. NAT (user-mode) NICs have no TAP: guest traffic
//   is QEMU's own sockets and cannot be filtered here. That
//   limitation is surfaced as a warning, never silently
//   claimed as filtered.
// - Chains cover the paths bridged traffic can take:
//   bridge-family forward/input/output matched by TAP port
//   (guest <-> LAN, guest <-> guest, guest <-> host), plus
//   inet input/output/forward matched by guest MAC (the TAP
//   name is not visible there: after bridging, iifname is
//   the bridge device). The inet chains run at priority 0,
//   after the existing management-plane chain (priority
//   -10), and an accept in an earlier hook never skips later
//   base chains, so an "accept" exception here can never
//   open the management plane.
// - "accept" rules exist only as exceptions ahead of a broader
//   "drop" (first match wins, rule order is preserved).

#[derive(Clone, Debug, PartialEq)]
pub struct VmFwRule {
    pub enabled: bool,
    pub direction: String, // "out" (guest->outside) | "in" (outside->guest) | "both"
    pub action: String,    // "drop" | "accept"
    pub proto: String,     // "any" | "tcp" | "udp" | "icmp"
    pub src: String,       // CIDR or "" (any); v4 or v6
    pub dst: String,       // CIDR or "" (any); same family as src when both set
    pub dst_port: String,  // "" | "443" | "8000-8010" (tcp/udp only)
    pub note: String,      // operator note, single line
}

impl Default for VmFwRule {
    fn default() -> Self {
        VmFwRule {
            enabled: true,
            direction: "out".into(),
            action: "drop".into(),
            proto: "any".into(),
            src: String::new(),
            dst: String::new(),
            dst_port: String::new(),
            note: String::new(),
        }
    }
}

/// Parse and normalise a CIDR (bare address = host route).
/// Returns (family 4/6, network address text, prefix len).
pub fn parse_cidr(text: &str) -> Result<(u8, String, u32), String> {
    let text = text.trim();
    let (addr_text, prefix_text) = match text.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (text, None),
    };
    if let Ok(addr) = addr_text.parse::<std::net::Ipv4Addr>() {
        let prefix: u32 = match prefix_text {
            Some(p) => p
                .parse()
                .map_err(|_| format!("CIDRのプレフィックス長が不正です: {text}"))?,
            None => 32,
        };
        if prefix > 32 {
            return Err(format!("IPv4 CIDRのプレフィックス長は0〜32です: {text}"));
        }
        let mask: u32 = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let network = std::net::Ipv4Addr::from(u32::from(addr) & mask);
        return Ok((4, network.to_string(), prefix));
    }
    if let Ok(addr) = addr_text.parse::<std::net::Ipv6Addr>() {
        let prefix: u32 = match prefix_text {
            Some(p) => p
                .parse()
                .map_err(|_| format!("CIDRのプレフィックス長が不正です: {text}"))?,
            None => 128,
        };
        if prefix > 128 {
            return Err(format!("IPv6 CIDRのプレフィックス長は0〜128です: {text}"));
        }
        let mask: u128 = if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        };
        let network = std::net::Ipv6Addr::from(u128::from(addr) & mask);
        return Ok((6, network.to_string(), prefix));
    }
    Err(format!("IPアドレス/CIDRが不正です: {text}"))
}

fn cidr_text(text: &str) -> Result<Option<(u8, String)>, String> {
    if text.trim().is_empty() {
        return Ok(None);
    }
    let (family, network, prefix) = parse_cidr(text)?;
    Ok(Some((family, format!("{network}/{prefix}"))))
}

/// Parse "443" or "8000-8010" into (first, last).
pub fn parse_port_range(text: &str) -> Result<Option<(u16, u16)>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let (first, last) = match text.split_once('-') {
        Some((a, b)) => (
            a.trim()
                .parse::<u16>()
                .map_err(|_| format!("ポートが不正です: {text}"))?,
            b.trim()
                .parse::<u16>()
                .map_err(|_| format!("ポートが不正です: {text}"))?,
        ),
        None => {
            let port: u16 = text
                .parse()
                .map_err(|_| format!("ポートが不正です: {text}"))?;
            (port, port)
        }
    };
    if first == 0 || last == 0 {
        return Err("ポート0は使えません".into());
    }
    if first > last {
        return Err(format!("ポート範囲が逆転しています: {text}"));
    }
    Ok(Some((first, last)))
}

impl VmFwRule {
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(self.direction.as_str(), "out" | "in" | "both") {
            return Err(format!(
                "ファイアウォール方向は out/in/both のどれかです: {}",
                self.direction
            ));
        }
        if !matches!(self.action.as_str(), "drop" | "accept") {
            return Err(format!(
                "ファイアウォール動作は drop/accept のどれかです: {}",
                self.action
            ));
        }
        if !matches!(self.proto.as_str(), "any" | "tcp" | "udp" | "icmp") {
            return Err(format!(
                "ファイアウォールプロトコルは any/tcp/udp/icmp のどれかです: {}",
                self.proto
            ));
        }
        let src = cidr_text(&self.src)?;
        let dst = cidr_text(&self.dst)?;
        if let (Some((sf, _)), Some((df, _))) = (&src, &dst) {
            if sf != df {
                return Err("送信元と宛先のアドレスファミリ（IPv4/IPv6）を揃えてください".into());
            }
        }
        let ports = parse_port_range(&self.dst_port)?;
        if ports.is_some() && !matches!(self.proto.as_str(), "tcp" | "udp") {
            return Err("宛先ポートを指定する場合はプロトコルを tcp か udp にしてください".into());
        }
        if self.note.chars().count() > 128 || self.note.contains(['\r', '\n']) {
            return Err("ファイアウォールのメモは128文字以内の1行にしてください".into());
        }
        Ok(())
    }

    /// Human one-liner for UI lists.
    pub fn describe(&self) -> String {
        let direction = match self.direction.as_str() {
            "in" => "受信",
            "both" => "送受信",
            _ => "送信",
        };
        let action = if self.action == "accept" {
            "許可（例外）"
        } else {
            "拒否"
        };
        let mut parts = vec![direction.to_string(), action.to_string()];
        if self.proto != "any" {
            parts.push(self.proto.to_uppercase());
        }
        if !self.src.trim().is_empty() {
            parts.push(format!("{} から", self.src.trim()));
        }
        if !self.dst.trim().is_empty() {
            parts.push(format!("{} へ", self.dst.trim()));
        }
        if !self.dst_port.trim().is_empty() {
            parts.push(format!("ポート {}", self.dst_port.trim()));
        }
        if parts.len() == 2 {
            parts.push("全通信".into());
        }
        if !self.enabled {
            parts.push("（無効）".into());
        }
        if !self.note.trim().is_empty() {
            parts.push(format!("- {}", self.note.trim()));
        }
        parts.join(" ")
    }

    /// nft match fragments behind a caller-supplied match
    /// prefix (TAP port or guest MAC). Returns one or two
    /// rule bodies (ICMP with no address family needs both
    /// icmp and icmpv6 matches).
    fn nft_bodies(&self, prefix: &str) -> Result<Vec<String>, String> {
        self.validate()?;
        let iface = prefix.to_string();
        let src = cidr_text(&self.src)?;
        let dst = cidr_text(&self.dst)?;
        let family = src
            .as_ref()
            .map(|(f, _)| *f)
            .or_else(|| dst.as_ref().map(|(f, _)| *f));
        let addr_match = |family: u8| -> String {
            let mut parts = Vec::new();
            let kw = if family == 6 { "ip6" } else { "ip" };
            if let Some((_, text)) = &src {
                parts.push(format!("{kw} saddr {text}"));
            }
            if let Some((_, text)) = &dst {
                parts.push(format!("{kw} daddr {text}"));
            }
            parts.join(" ")
        };
        let ports = parse_port_range(&self.dst_port)?;
        let port_match = match (&self.proto, ports) {
            (proto, Some((first, last))) if first == last => {
                format!("{proto} dport {first}")
            }
            (proto, Some((first, last))) => format!("{proto} dport {first}-{last}"),
            _ => String::new(),
        };
        let join = |parts: Vec<String>| -> String {
            parts
                .into_iter()
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        };
        let bodies = match self.proto.as_str() {
            "tcp" | "udp" => {
                let proto_match = if ports.is_some() {
                    port_match
                } else {
                    format!("meta l4proto {}", self.proto)
                };
                vec![join(vec![
                    iface,
                    family.map(addr_match).unwrap_or_default(),
                    proto_match,
                    self.action.clone(),
                ])]
            }
            "icmp" => match family {
                Some(4) => vec![join(vec![
                    iface,
                    addr_match(4),
                    "meta l4proto icmp".into(),
                    self.action.clone(),
                ])],
                Some(6) => vec![join(vec![
                    iface,
                    addr_match(6),
                    "meta l4proto icmpv6".into(),
                    self.action.clone(),
                ])],
                _ => vec![
                    join(vec![
                        iface.clone(),
                        "meta l4proto icmp".into(),
                        self.action.clone(),
                    ]),
                    join(vec![
                        iface,
                        "meta l4proto icmpv6".into(),
                        self.action.clone(),
                    ]),
                ],
            },
            _ => vec![join(vec![
                iface,
                family.map(addr_match).unwrap_or_default(),
                self.action.clone(),
            ])],
        };
        Ok(bodies)
    }
}

/// Declarative encoding for one VM's rules ([vm] section):
/// `fw_rules=enabled|direction|action|proto|src|dst|port|note;...`
/// with percent-encoded free-text fields (src/dst/note).
pub fn render_fw_rules(rules: &[VmFwRule]) -> String {
    rules
        .iter()
        .map(|r| {
            format!(
                "{}|{}|{}|{}|{}|{}|{}|{}",
                bool01(r.enabled),
                r.direction,
                r.action,
                r.proto,
                pct_encode(r.src.trim()),
                pct_encode(r.dst.trim()),
                r.dst_port.trim(),
                pct_encode(r.note.trim())
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}

pub fn parse_fw_rules(text: &str) -> Result<Vec<VmFwRule>, String> {
    let mut out = Vec::new();
    for part in text.split(';').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let f: Vec<&str> = part.split('|').collect();
        if f.len() != 8 {
            return Err(format!(
                "ファイアウォールルールの書式が不正です: {part}（enabled|direction|action|proto|src|dst|port|note）"
            ));
        }
        let rule = VmFwRule {
            enabled: parse_bool01(f[0], "fw_rules.enabled")?,
            direction: f[1].trim().to_string(),
            action: f[2].trim().to_string(),
            proto: f[3].trim().to_string(),
            src: pct_decode(f[4].trim())?,
            dst: pct_decode(f[5].trim())?,
            dst_port: f[6].trim().to_string(),
            note: pct_decode(f[7].trim())?,
        };
        rule.validate()?;
        out.push(rule);
    }
    if out.len() > 64 {
        return Err("ファイアウォールルールは1VMあたり64件までです".into());
    }
    Ok(out)
}

/// Warnings for a VM's rule set against its NIC configuration
/// (NAT NICs cannot be filtered; accept with no later drop is
/// a no-op; a drop-all makes later rules unreachable).
pub fn fw_warnings(def: &vm::VmDef, rules: &[VmFwRule]) -> Vec<String> {
    let mut warnings = Vec::new();
    let enabled: Vec<&VmFwRule> = rules.iter().filter(|r| r.enabled).collect();
    if enabled.is_empty() {
        return warnings;
    }
    let bridged = def.nics.iter().filter(|n| n.mode == "bridge").count();
    let nat = def.nics.len() - bridged;
    if bridged == 0 {
        warnings.push(format!(
            "VM {} のNICは全てNAT（ユーザーモード）のため、ファイアウォールは適用されません。ブリッジ接続に変更してください",
            def.id
        ));
    } else if nat > 0 {
        warnings.push(format!(
            "VM {} のNAT NIC（{nat}枚）はファイアウォール対象外です（ブリッジNICのみ適用）",
            def.id
        ));
    }
    for (i, rule) in enabled.iter().enumerate() {
        if rule.action == "accept" && !enabled[i + 1..].iter().any(|r| r.action == "drop") {
            warnings.push(format!(
                "VM {} ルール{}「{}」は許可（例外）ですが、後ろに拒否ルールが無いため効果がありません（既定は全許可です）",
                def.id,
                i + 1,
                rule.describe()
            ));
        }
        let drop_all = rule.action == "drop"
            && rule.proto == "any"
            && rule.src.trim().is_empty()
            && rule.dst.trim().is_empty()
            && rule.dst_port.trim().is_empty();
        if drop_all && i + 1 < enabled.len() {
            warnings.push(format!(
                "VM {} ルール{}は全通信拒否のため、後ろのルール{}件には到達しません",
                def.id,
                i + 1,
                enabled.len() - i - 1
            ));
        }
    }
    warnings
}

/// Generate the full nftables ruleset for all VMs. Pure:
/// takes (VM id, bridged NICs as (index, MAC), rules) so it
/// is unit-testable without a running host. Rule order
/// within a VM is preserved; VMs are emitted in id order.
pub fn vm_firewall_ruleset(
    vms: &[(u32, Vec<(usize, String)>, Vec<VmFwRule>)],
) -> Result<String, String> {
    let mut sorted: Vec<&(u32, Vec<(usize, String)>, Vec<VmFwRule>)> = vms.iter().collect();
    sorted.sort_by_key(|v| v.0);
    // bridge family, matched by TAP port (authoritative).
    let mut bridge_forward: Vec<String> = Vec::new();
    let mut bridge_input: Vec<String> = Vec::new();
    let mut bridge_output: Vec<String> = Vec::new();
    // inet family, matched by guest MAC (TAP name invisible).
    let mut inet_input: Vec<String> = Vec::new();
    let mut inet_output: Vec<String> = Vec::new();
    let mut inet_forward: Vec<String> = Vec::new();
    for (vm_id, bridged_nics, rules) in sorted {
        for rule in rules.iter().filter(|r| r.enabled) {
            rule.validate()
                .map_err(|e| format!("VM {vm_id} のファイアウォールルール: {e}"))?;
            let directions: &[&str] = match rule.direction.as_str() {
                "in" => &["in"],
                "both" => &["out", "in"],
                _ => &["out"],
            };
            for (nic_index, mac) in bridged_nics {
                if !settings::valid_mac(mac) {
                    return Err(format!("VM {vm_id} NIC{nic_index} のMACが不正です: {mac}"));
                }
                let tap = hostdev::tap_name(*vm_id, *nic_index);
                for direction in directions {
                    let (port_prefix, mac_prefix) = if *direction == "out" {
                        (format!("iifname \"{tap}\""), format!("ether saddr {mac}"))
                    } else {
                        (format!("oifname \"{tap}\""), format!("ether daddr {mac}"))
                    };
                    for body in rule.nft_bodies(&port_prefix)? {
                        let line = format!("  {body}\n");
                        bridge_forward.push(line.clone());
                        if *direction == "out" {
                            bridge_input.push(line);
                        } else {
                            bridge_output.push(line);
                        }
                    }
                    for body in rule.nft_bodies(&mac_prefix)? {
                        let line = format!("  {body}\n");
                        inet_forward.push(line.clone());
                        if *direction == "out" {
                            inet_input.push(line);
                        } else {
                            inet_output.push(line);
                        }
                    }
                }
            }
        }
    }
    let mut s = String::new();
    s.push_str("table bridge yadoos_vmfw {\n");
    for (chain, hook, lines) in [
        ("forward", "forward", &bridge_forward),
        ("input", "input", &bridge_input),
        ("output", "output", &bridge_output),
    ] {
        s.push_str(&format!(
            " chain {chain} {{\n  type filter hook {hook} priority 0; policy accept;\n"
        ));
        for line in lines {
            s.push_str(line);
        }
        s.push_str(" }\n");
    }
    s.push_str("}\n");
    s.push_str("table inet yadoos_vmfw {\n");
    for (chain, hook, lines) in [
        ("input", "input", &inet_input),
        ("output", "output", &inet_output),
        ("forward", "forward", &inet_forward),
    ] {
        s.push_str(&format!(
            " chain {chain} {{\n  type filter hook {hook} priority 0; policy accept;\n"
        ));
        for line in lines {
            s.push_str(line);
        }
        s.push_str(" }\n");
    }
    s.push_str("}\n");
    Ok(s)
}

/// Build the ruleset from the live config plus the caller's
/// per-VM rule sets (declarative storage is part of wiring).
pub fn vm_firewall_ruleset_live(
    rules_by_vm: &HashMap<u32, Vec<VmFwRule>>,
) -> Result<String, String> {
    let cfg = vm::config_snapshot();
    let vms: Vec<(u32, Vec<(usize, String)>, Vec<VmFwRule>)> = cfg
        .vms
        .iter()
        .map(|def| {
            let bridged: Vec<(usize, String)> = def
                .nics
                .iter()
                .enumerate()
                .filter(|(_, n)| n.mode == "bridge")
                .map(|(i, _)| (i, def.mac_for(i)))
                .collect();
            (
                def.id,
                bridged,
                rules_by_vm.get(&def.id).cloned().unwrap_or_default(),
            )
        })
        .collect();
    vm_firewall_ruleset(&vms)
}

fn vm_fw_state() -> &'static Mutex<(String, bool)> {
    static S: OnceLock<Mutex<(String, bool)>> = OnceLock::new();
    S.get_or_init(|| Mutex::new((String::new(), false)))
}

/// (applied_ok, drop_rule_count) for UI/API honesty display.
pub fn vm_firewall_status() -> (bool, usize) {
    let (rules, ok) = vm_fw_state().lock().unwrap().clone();
    (ok, rules.matches(" drop").count())
}

/// Apply the VM firewall ruleset if it changed. Same pattern
/// as hostdev::apply_firewall: load modules, replace our
/// tables atomically via `nft -f -`, log the outcome. Failure
/// is surfaced (status + log), never silent, and never blocks
/// VM operation.
pub fn apply_vm_firewall(rules_by_vm: &HashMap<u32, Vec<VmFwRule>>) -> Result<String, String> {
    let rules = vm_firewall_ruleset_live(rules_by_vm)?;
    {
        let state = vm_fw_state().lock().unwrap();
        if state.0 == rules && state.1 {
            return Ok("VMファイアウォールは変更なし".into());
        }
    }
    for m in ["nf_tables", "nf_conntrack", "nft_ct", "bridge"] {
        sys::load_module_named(m);
    }
    let script = format!("delete table bridge yadoos_vmfw\ndelete table inet yadoos_vmfw\n{rules}");
    let run_nft = |input: &str| -> bool {
        std::process::Command::new("/usr/sbin/nft")
            .args(["-f", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                if let Some(stdin) = child.stdin.as_mut() {
                    let _ = stdin.write_all(input.as_bytes());
                }
                child.wait_with_output()
            })
            .map(|out| out.status.success())
            .unwrap_or(false)
    };
    // `delete table` fails when a table does not exist yet;
    // retry with the bare ruleset (first apply).
    let ok = run_nft(&script) || run_nft(&rules);
    let changed = vm_fw_state().lock().unwrap().0 != rules;
    *vm_fw_state().lock().unwrap() = (rules.clone(), ok);
    let drop_count = rules.matches(" drop").count();
    if changed || !ok {
        state::log_line(format!(
            "[net] VMファイアウォール（nftables）{}: 拒否ルール{}件（既定は全許可）",
            if ok { "適用" } else { "適用失敗" },
            drop_count
        ));
    }
    if ok {
        Ok(format!(
            "VMファイアウォールを適用しました（拒否ルール{drop_count}件）"
        ))
    } else {
        Err(
            "VMファイアウォールの適用に失敗しました（nftables）。VM自体は従来通り通信できます"
                .into(),
        )
    }
}

// ---------------------------------------------------------- tests ----

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "yado-ops2-{tag}-{}-{}",
            std::process::id(),
            state::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn pct_and_base64_roundtrip() {
        for value in [
            "",
            "plain",
            "https://example.com/hook?a=1&b=2",
            "p@ss w;rd|=%",
            "日本語",
        ] {
            assert_eq!(pct_decode(&pct_encode(value)).unwrap(), value);
        }
        assert!(pct_decode("%zz").is_err());
        assert!(pct_decode("%1").is_err());
        assert_eq!(base64_encode(b"Man"), "TWFu");
        assert_eq!(base64_encode(b"Ma"), "TWE=");
        assert_eq!(base64_encode(b""), "");
    }

    #[test]
    fn mask_secrets_covers_config_urls_headers_keys() {
        let text = "\
hostname=yadoos\n\
vnc_password=hunter2\n\
notify_webhook_url=https%3A%2F%2Fdiscord.example%2Fapi%2Fwebhooks%2F123%2Fsecret-token\n\
notify_smtp_password=p@ss\n\
web_port=8080\n\
log line Authorization: Bearer abcdefghijklmnop\n\
see https://user:pass@example.com/path?token=abc&ok=1 end\n\
-----BEGIN PRIVATE KEY-----\n\
MIIsecret\n\
-----END PRIVATE KEY-----\n\
after=visible\n";
        let masked = mask_secrets(text);
        for secret in [
            "hunter2",
            "secret-token",
            "p@ss",
            "abcdefghijklmnop",
            "user:pass",
            "token=abc",
            "MIIsecret",
        ] {
            assert!(!masked.contains(secret), "leaked {secret}:\n{masked}");
        }
        assert!(masked.contains("hostname=yadoos"));
        assert!(masked.contains("web_port=8080"));
        assert!(masked.contains("example.com/path"));
        assert!(masked.contains("ok=1"));
        assert!(masked.contains("after=visible"));
        // "pin" must not mask unrelated keys containing it.
        assert!(mask_secrets("spinning=1\n").contains("spinning=1"));
        assert!(!mask_secrets("pin=1234\n").contains("1234"));
    }

    #[test]
    fn mask_ip_mac_optional() {
        let masked = mask_ip_mac("eth0 addr=192.168.1.10/24 mac aa:bb:cc:dd:ee:ff host yadoos");
        assert!(!masked.contains("192.168.1.10"), "{masked}");
        assert!(!masked.contains("aa:bb"), "{masked}");
        assert!(masked.contains("yadoos"));
    }

    #[test]
    fn stored_zip_roundtrip_via_existing_reader() {
        let entries = vec![
            ("summary.txt".to_string(), "概要\n".as_bytes().to_vec()),
            ("config-masked.conf".to_string(), b"[host]\n".to_vec()),
        ];
        let zip = write_stored_zip(&entries, 1797431760).unwrap();
        let read = crate::zip::read_zip(&zip).unwrap();
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].name, "summary.txt");
        assert_eq!(read[0].data, "概要\n".as_bytes());
        assert!(write_stored_zip(&[("../evil".into(), vec![1])], 0).is_err());
    }

    #[test]
    fn kvm_guide_per_cause() {
        let virt = hostdev::VirtInfo::default();
        let ready = kvm_guide(&vm::KvmProbe::Ready, &virt);
        assert!(ready[0].contains("有効"));
        let no_flag = kvm_guide(&vm::KvmProbe::NoVirtFlag, &virt).join("\n");
        assert!(no_flag.contains("BIOS"));
        assert!(no_flag.contains("TCG"));
        let mut nested_virt = hostdev::VirtInfo::default();
        nested_virt.hypervisor = true;
        let nested = kvm_guide(&vm::KvmProbe::NoVirtFlag, &nested_virt).join("\n");
        assert!(nested.contains("ネスト仮想化"), "{nested}");
        let bios = kvm_guide(
            &vm::KvmProbe::ModuleNotLoaded(
                "kvm_intel: errno 95 / カーネルログ: kvm: disabled by bios".into(),
            ),
            &virt,
        )
        .join("\n");
        assert!(bios.contains("disabled by bios"));
        assert!(bios.contains("ロック"));
        let busy = kvm_guide(&vm::KvmProbe::CreateVmFailed(16), &virt).join("\n");
        assert!(busy.contains("EBUSY"));
        let api = kvm_guide(&vm::KvmProbe::ApiMismatch(-1, 25), &virt).join("\n");
        assert!(api.contains("accel=kvm:tcg"));
        for probe in [
            vm::KvmProbe::DevKvmMissing,
            vm::KvmProbe::OpenFailed(13),
            vm::KvmProbe::ModuleNotLoaded(String::new()),
        ] {
            assert!(!kvm_guide(&probe, &virt).is_empty());
        }
    }

    #[test]
    fn setup_progress_required_only() {
        let mut facts = SetupFacts::default();
        facts.live_mode = true;
        let progress = evaluate_setup(&facts);
        assert_eq!(progress.percent, 0);
        assert!(!progress.complete);
        assert_eq!(progress.required_total, 6);
        facts.live_mode = false;
        facts.installed = true;
        facts.has_admin = true;
        facts.has_ip = true;
        facts.kvm_ack_tcg = true; // TCG accepted counts as done
        facts.vm_count = 1;
        facts.backup_count = 1;
        let progress = evaluate_setup(&facts);
        assert_eq!(progress.percent, 100);
        assert!(progress.complete);
        // Optional steps remain visible but do not block.
        assert!(progress.steps.iter().any(|s| !s.required && !s.done));
    }

    #[test]
    fn notify_config_roundtrip_and_validation() {
        let cfg = NotifyConfig {
            enabled: true,
            webhook_url: "https://discord.example/api/webhooks/1/tok;en|x".into(),
            webhook_format: "discord".into(),
            webhook_auth: "Bearer abc".into(),
            smtp_host: "smtp.example.com".into(),
            smtp_port: 0,
            smtp_security: "starttls".into(),
            smtp_user: "user@example.com".into(),
            smtp_password: "p@ss;word|=%".into(),
            smtp_from: "yadoos@example.com".into(),
            smtp_to: "ops@example.com, admin@example.com".into(),
            events: vec!["alert".into(), "backup_fail".into()],
            min_level: "warn".into(),
            cooldown_secs: 600,
        };
        cfg.validate().unwrap();
        assert_eq!(cfg.smtp_effective_port(), 587);
        let pairs: HashMap<String, String> = cfg.render_pairs().into_iter().collect();
        // No raw separators from secrets leak into the encoding.
        assert!(!pairs["notify_smtp_password"].contains(';'));
        assert!(!pairs["notify_webhook_url"].contains('|'));
        let parsed = NotifyConfig::parse_pairs(&|k| pairs.get(k).cloned()).unwrap();
        assert_eq!(parsed, cfg);
        // Summary never shows secrets.
        let summary = cfg.summary();
        assert!(!summary.contains("tok;en"), "{summary}");
        assert!(!summary.contains("p@ss"), "{summary}");
        // Cleartext SMTP password refused.
        let mut bad = cfg.clone();
        bad.smtp_security = "none".into();
        assert!(bad.validate().is_err());
        // Userinfo in webhook URL refused.
        let mut bad = cfg.clone();
        bad.webhook_url = "https://user:pass@example.com/hook".into();
        assert!(bad.validate().is_err());
        // Enabled with no channel refused.
        let bad = NotifyConfig {
            enabled: true,
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn notify_filtering_and_cooldown() {
        let cfg = NotifyConfig {
            enabled: true,
            webhook_url: "https://example.com/hook".into(),
            events: vec!["alert".into()],
            min_level: "warn".into(),
            cooldown_secs: 3600,
            ..Default::default()
        };
        let warn = NotifyEvent::new("alert", "warn", "容量", "90%");
        let info = NotifyEvent::new("alert", "info", "容量", "50%");
        let other = NotifyEvent::new("backup_ok", "crit", "完了", "ok");
        assert!(cfg.wants(&warn));
        assert!(!cfg.wants(&info));
        assert!(!cfg.wants(&other));
        assert!(cfg.wants(&NotifyEvent::test()));
        let mut gate = NotifyGate::new();
        assert!(gate.should_send(&warn, 3600, 1000));
        assert!(!gate.should_send(&warn, 3600, 2000));
        assert!(gate.should_send(&warn, 3600, 1000 + 3600));
        assert!(gate.should_send(&NotifyEvent::test(), 3600, 2000));
    }

    #[test]
    fn http_url_parse() {
        assert_eq!(
            parse_http_url("https://example.com/hook?x=1").unwrap(),
            HttpUrl {
                tls: true,
                host: "example.com".into(),
                port: 443,
                path: "/hook?x=1".into()
            }
        );
        assert_eq!(
            parse_http_url("http://192.168.1.5:8080/a").unwrap().port,
            8080
        );
        assert_eq!(parse_http_url("http://[::1]:9000/a").unwrap().host, "::1");
        assert!(parse_http_url("ftp://example.com/").is_err());
        assert!(parse_http_url("https://user:pass@example.com/").is_err());
        assert!(parse_http_url("https:///path").is_err());
    }

    #[test]
    fn webhook_payload_formats() {
        let event = NotifyEvent::new("alert", "crit", "SMART異常", "/dev/sda FAILED");
        let mut cfg = NotifyConfig::default();
        let generic = webhook_payload(&cfg, &event);
        let parsed = json::parse(&generic).unwrap();
        assert_eq!(parsed.get("event").unwrap().as_str(), Some("alert"));
        assert_eq!(parsed.get("level").unwrap().as_str(), Some("crit"));
        cfg.webhook_format = "discord".into();
        let discord = webhook_payload(&cfg, &event);
        assert!(json::parse(&discord).unwrap().get("content").is_some());
        cfg.webhook_format = "slack".into();
        let slack = webhook_payload(&cfg, &event);
        assert!(json::parse(&slack).unwrap().get("text").is_some());
    }

    /// Real HTTP webhook against a local server: verifies the
    /// request line, JSON body and status handling.
    #[test]
    fn webhook_http_local_server() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut received = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&received);
                if let Some(head_end) = text.find("\r\n\r\n") {
                    let length: usize = text[..head_end]
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                v.trim().parse().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if received.len() >= head_end + 4 + length {
                        break;
                    }
                }
            }
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            String::from_utf8_lossy(&received).into_owned()
        });
        let cfg = NotifyConfig {
            enabled: true,
            webhook_url: format!("http://127.0.0.1:{port}/hook"),
            ..Default::default()
        };
        let result = send_webhook(&cfg, &NotifyEvent::test()).unwrap();
        assert!(result.contains("204"), "{result}");
        let request = server.join().unwrap();
        assert!(request.starts_with("POST /hook HTTP/1.1"), "{request}");
        assert!(request.contains("\"event\":\"test\""), "{request}");
    }

    /// Real SMTP conversation against a local fake server
    /// (security=none, no auth): greeting/EHLO/MAIL/RCPT/DATA.
    #[test]
    fn smtp_local_server() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut transcript = String::new();
            writer.write_all(b"220 fake ESMTP\r\n").unwrap();
            let mut in_data = false;
            loop {
                let mut line = String::new();
                use std::io::BufRead;
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                transcript.push_str(&line);
                if in_data {
                    if line == ".\r\n" {
                        in_data = false;
                        writer.write_all(b"250 queued\r\n").unwrap();
                    }
                    continue;
                }
                let reply: &[u8] = if line.starts_with("EHLO") {
                    b"250-fake\r\n250 OK\r\n"
                } else if line.starts_with("DATA") {
                    in_data = true;
                    b"354 go ahead\r\n"
                } else if line.starts_with("QUIT") {
                    writer.write_all(b"221 bye\r\n").unwrap();
                    break;
                } else {
                    b"250 OK\r\n"
                };
                writer.write_all(reply).unwrap();
            }
            transcript
        });
        let cfg = NotifyConfig {
            enabled: true,
            smtp_host: "127.0.0.1".into(),
            smtp_port: port,
            smtp_security: "none".into(),
            smtp_from: "yadoos@example.com".into(),
            smtp_to: "ops@example.com".into(),
            ..Default::default()
        };
        // validate_email would reject a bare IP host? No: host
        // is not an email; from/to are proper addresses.
        let result = send_smtp(&cfg, &NotifyEvent::test()).unwrap();
        assert!(result.contains("送信"), "{result}");
        let transcript = server.join().unwrap();
        assert!(
            transcript.contains("MAIL FROM:<yadoos@example.com>"),
            "{transcript}"
        );
        assert!(
            transcript.contains("RCPT TO:<ops@example.com>"),
            "{transcript}"
        );
        assert!(transcript.contains("Subject: =?UTF-8?B?"), "{transcript}");
        assert!(
            transcript.contains("Content-Transfer-Encoding: base64"),
            "{transcript}"
        );
    }

    #[test]
    fn ext_backup_config_roundtrip() {
        let cfg = ExtBackupConfig {
            enabled: true,
            mode: "dir".into(),
            device: String::new(),
            dir: "/mnt/nas/yadoos backup".into(),
            subdir: "yadoos-backups".into(),
            keep: 5,
            after_backup: true,
            include_config: false,
        };
        let pairs: HashMap<String, String> = cfg.render_pairs().into_iter().collect();
        let parsed = ExtBackupConfig::parse_pairs(&|k| pairs.get(k).cloned()).unwrap();
        assert_eq!(parsed, cfg);
        assert!(valid_device_name("sdb1"));
        assert!(valid_device_name("nvme0n1p2"));
        assert!(!valid_device_name("../sdb1"));
        assert!(!valid_device_name("loop0"));
        let mut bad = cfg.clone();
        bad.subdir = "../escape".into();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn ext_copy_verify_skip_prune_and_safety() {
        let root = temp_dir("extcopy");
        let data = root.join("data");
        let backups = data.join("backups");
        std::fs::create_dir_all(&backups).unwrap();
        let dest = root.join("usb").join("yadoos-backups");
        // Two VM backups + one config backup.
        for (name, body) in [
            ("vm101-1000-0001aaaa.yadobak.tar", "first"),
            ("vm101-2000-0002bbbb.yadobak.tar", "second-backup"),
            ("config-2000-0003cccc.yadobak.tar", "config"),
        ] {
            std::fs::write(backups.join(name), body).unwrap();
        }
        // Pre-existing old generation + an unrelated file that
        // must never be pruned.
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(dest.join("vm101-0500-0000old0.yadobak.tar"), "old").unwrap();
        std::fs::write(dest.join("keep-me.txt"), "mine").unwrap();

        let report = copy_backups_to_dir(&data, &dest, 2, true, None).unwrap();
        assert!(report.is_ok(), "{:?}", report.errors);
        assert_eq!(report.copied.len(), 3);
        // keep=2 for vm101: the pre-existing oldest is pruned.
        assert_eq!(report.pruned, vec!["vm101-0500-0000old0.yadobak.tar"]);
        assert!(dest.join("keep-me.txt").exists());
        assert!(dest.join("vm101-2000-0002bbbb.yadobak.tar.sha256").exists());
        assert_eq!(
            std::fs::read_to_string(dest.join("vm101-2000-0002bbbb.yadobak.tar")).unwrap(),
            "second-backup"
        );
        // Second run: everything verified and skipped.
        let report = copy_backups_to_dir(&data, &dest, 2, true, None).unwrap();
        assert_eq!(report.copied.len(), 0);
        assert_eq!(report.skipped.len(), 3);
        // Corrupted destination copy is detected and re-copied.
        std::fs::write(dest.join("config-2000-0003cccc.yadobak.tar"), "XXXXXX").unwrap();
        let report = copy_backups_to_dir(&data, &dest, 2, true, None).unwrap();
        assert_eq!(report.copied, vec!["config-2000-0003cccc.yadobak.tar"]);
        // Destination inside the data dir is refused.
        assert!(copy_backups_to_dir(&data, &data.join("backups2"), 2, true, None).is_err());
        // Named copy with a bad name is refused.
        assert!(copy_backups_to_dir(
            &data,
            &dest,
            2,
            true,
            Some(&["../evil.yadobak.tar".to_string()])
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    fn sample(unix: i64, cpu: f64) -> HistorySample {
        HistorySample {
            unix,
            cpu_pct: Some(cpu),
            mem_used_pct: 50.0,
            data_used_pct: 40.0,
            load1: 1.0,
            temp_max_c: Some(60.0),
            vms_running: 1,
            vms_total: 2,
            net_rx_bytes: unix as u64,
            net_tx_bytes: unix as u64 * 2,
            vms: vec![VmSample {
                id: 101,
                cpu_pct: Some(cpu / 2.0),
                rss_mib: 512,
            }],
        }
    }

    #[test]
    fn history_line_roundtrip_and_json() {
        let s = sample(1797431760, 42.5);
        let parsed = HistorySample::parse_line(&s.render_line()).unwrap();
        assert_eq!(parsed.unix, s.unix);
        assert_eq!(parsed.cpu_pct, Some(42.5));
        assert_eq!(parsed.vms.len(), 1);
        assert_eq!(parsed.vms[0].rss_mib, 512);
        let json_text = history_json(&[s], 0, 0);
        let parsed = json::parse(&json_text).unwrap();
        assert_eq!(parsed.get("samples").unwrap().as_arr().unwrap().len(), 1);
        assert!(parsed.get("vms").unwrap().get("101").is_some());
    }

    #[test]
    fn history_downsample_and_retention() {
        let now = 1_800_000_000i64;
        let mut samples = Vec::new();
        // 8 days ago: dropped by 7-day retention.
        samples.push(sample(now - 8 * 86400, 10.0));
        // 2 days ago, three samples inside one 10-min bucket.
        let bucket = (now - 2 * 86400).div_euclid(600) * 600;
        samples.push(sample(bucket, 10.0));
        samples.push(sample(bucket + 60, 20.0));
        samples.push(sample(bucket + 120, 30.0));
        // Recent raw samples stay untouched.
        samples.push(sample(now - 3600, 55.0));
        samples.push(sample(now - 60, 65.0));
        let kept = downsample_history(&samples, now, 7);
        assert_eq!(kept.len(), 3, "{kept:?}");
        assert_eq!(kept[0].unix, bucket);
        assert_eq!(kept[0].cpu_pct, Some(20.0)); // averaged
        assert_eq!(kept[0].vms[0].cpu_pct, Some(10.0));
        assert_eq!(kept[1].cpu_pct, Some(55.0));
        assert_eq!(kept[2].cpu_pct, Some(65.0));
    }

    #[test]
    fn history_record_and_load_file() {
        let dir = temp_dir("history");
        let cfg = HistoryConfig::default();
        let now = state::unix_now();
        record_history_sample(&dir, sample(now - 120, 10.0), &cfg).unwrap();
        let count = record_history_sample(&dir, sample(now - 60, 20.0), &cfg).unwrap();
        assert_eq!(count, 2);
        let loaded = load_history(&dir);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[1].cpu_pct, Some(20.0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sampler_parsers() {
        let stat = "cpu  100 0 100 800 0 0 0 0 50 0\ncpu0 50 0 50 400 0 0 0 0 0 0\n";
        assert_eq!(parse_proc_stat_cpu(stat), Some((1000, 800)));
        assert_eq!(cpu_busy_pct((1000, 800), (2000, 1600)), Some(20.0));
        assert_eq!(cpu_busy_pct((1000, 800), (1000, 800)), None);
        let net = "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n\
            lo: 1000 1 0 0 0 0 0 0 1000 1 0 0 0 0 0 0\n\
            eth0: 5000 1 0 0 0 0 0 0 3000 1 0 0 0 0 0 0\n\
            tap101-0: 9000 1 0 0 0 0 0 0 9000 1 0 0 0 0 0 0\n";
        assert_eq!(parse_net_dev(net), (5000, 3000));
        // comm with spaces and parentheses.
        let pid_stat = "1234 (qemu system (x86)) S 1 2 3 4 5 6 7 8 9 10 110 90 0 0";
        assert_eq!(parse_pid_jiffies(pid_stat), Some(200));
        assert_eq!(parse_pid_rss_mib("Name:\tqemu\nVmRSS:\t  524288 kB\n"), 512);
    }

    #[test]
    fn cidr_and_port_validation() {
        assert_eq!(
            parse_cidr("192.168.1.55/24").unwrap(),
            (4, "192.168.1.0".to_string(), 24)
        );
        assert_eq!(parse_cidr("10.0.0.5").unwrap().2, 32);
        assert_eq!(parse_cidr("2001:db8::1/64").unwrap().0, 6);
        assert!(parse_cidr("192.168.1.0/33").is_err());
        assert!(parse_cidr("999.1.1.1").is_err());
        assert!(parse_cidr("example.com").is_err());
        assert_eq!(parse_port_range("443").unwrap(), Some((443, 443)));
        assert_eq!(parse_port_range("8000-8010").unwrap(), Some((8000, 8010)));
        assert_eq!(parse_port_range("").unwrap(), None);
        assert!(parse_port_range("0").is_err());
        assert!(parse_port_range("9000-8000").is_err());
        assert!(parse_port_range("https").is_err());
    }

    #[test]
    fn fw_rule_validation_and_encoding_roundtrip() {
        let rules = vec![
            VmFwRule {
                direction: "out".into(),
                action: "accept".into(),
                proto: "tcp".into(),
                dst: "192.168.1.10/32".into(),
                dst_port: "443".into(),
                note: "例外;メモ|あり".into(),
                ..Default::default()
            },
            VmFwRule {
                direction: "out".into(),
                action: "drop".into(),
                proto: "any".into(),
                dst: "192.168.1.0/24".into(),
                ..Default::default()
            },
        ];
        for rule in &rules {
            rule.validate().unwrap();
        }
        let encoded = render_fw_rules(&rules);
        assert_eq!(parse_fw_rules(&encoded).unwrap(), rules);
        // Port without tcp/udp, mixed families, bad direction.
        let mut bad = VmFwRule::default();
        bad.dst_port = "80".into();
        assert!(bad.validate().is_err());
        let mut bad = VmFwRule::default();
        bad.src = "10.0.0.0/8".into();
        bad.dst = "2001:db8::/32".into();
        assert!(bad.validate().is_err());
        let mut bad = VmFwRule::default();
        bad.direction = "sideways".into();
        assert!(bad.validate().is_err());
        assert!(parse_fw_rules("1|out|drop").is_err());
    }

    #[test]
    fn fw_ruleset_default_accept_and_tap_matching() {
        // Empty: accept-policy tables only, no drop anywhere.
        let empty =
            vm_firewall_ruleset(&[(101, vec![(0, "52:54:00:59:41:65".into())], vec![])]).unwrap();
        assert!(empty.contains("policy accept"));
        assert!(!empty.contains(" drop"), "{empty}");
        // Exception before broad drop, order preserved.
        let rules = vec![
            VmFwRule {
                action: "accept".into(),
                proto: "tcp".into(),
                dst: "192.168.1.10".into(),
                dst_port: "443".into(),
                ..Default::default()
            },
            VmFwRule {
                action: "drop".into(),
                dst: "192.168.1.0/24".into(),
                ..Default::default()
            },
            VmFwRule {
                enabled: false,
                action: "drop".into(),
                ..Default::default()
            },
        ];
        let ruleset = vm_firewall_ruleset(&[(
            101,
            vec![
                (0, "52:54:00:59:41:65".into()),
                (1, "52:54:00:59:42:65".into()),
            ],
            rules,
        )])
        .unwrap();
        assert!(ruleset.contains("table bridge yadoos_vmfw"), "{ruleset}");
        assert!(ruleset.contains("table inet yadoos_vmfw"), "{ruleset}");
        // Management-plane chain (priority -10) stays first:
        // our inet chains are priority 0.
        assert!(ruleset.contains("hook input priority 0"), "{ruleset}");
        let accept_pos = ruleset.find("accept").unwrap();
        let drop_pos = ruleset.find("192.168.1.0/24").unwrap();
        assert!(accept_pos < drop_pos, "{ruleset}");
        assert!(
            ruleset.contains("iifname \"tap101-0\" ip daddr 192.168.1.10/32 tcp dport 443 accept")
        );
        assert!(ruleset.contains("iifname \"tap101-1\" ip daddr 192.168.1.0/24 drop"));
        // Disabled drop-all must not appear. The enabled
        // drop appears per tap in bridge forward+input and
        // per MAC in inet forward+input: 2 x 4 = 8 lines.
        assert_eq!(ruleset.matches("192.168.1.0/24 drop").count(), 8);
        assert!(ruleset.contains("ether saddr 52:54:00:59:41:65 ip daddr 192.168.1.0/24 drop"));
        // Inbound direction matches oifname + output chain.
        let inbound = vec![VmFwRule {
            direction: "in".into(),
            action: "drop".into(),
            proto: "udp".into(),
            src: "10.0.0.0/8".into(),
            dst_port: "53".into(),
            ..Default::default()
        }];
        let ruleset =
            vm_firewall_ruleset(&[(102, vec![(0, "52:54:00:59:41:66".into())], inbound)]).unwrap();
        assert!(ruleset.contains("oifname \"tap102-0\" ip saddr 10.0.0.0/8 udp dport 53 drop"));
        assert!(ruleset.contains("hook output priority 0"));
        // ICMP without family emits both icmp and icmpv6.
        let icmp = vec![VmFwRule {
            action: "drop".into(),
            proto: "icmp".into(),
            ..Default::default()
        }];
        let ruleset =
            vm_firewall_ruleset(&[(103, vec![(0, "52:54:00:59:41:67".into())], icmp)]).unwrap();
        assert!(ruleset.contains("meta l4proto icmp drop"));
        assert!(ruleset.contains("meta l4proto icmpv6 drop"));
    }

    #[test]
    fn fw_warnings_nat_and_noop_accept() {
        let mut def = vm::new_default(101, "test");
        // Default NIC is NAT.
        let rules = vec![VmFwRule {
            action: "drop".into(),
            ..Default::default()
        }];
        let warnings = fw_warnings(&def, &rules);
        assert!(warnings.iter().any(|w| w.contains("NAT")), "{warnings:?}");
        def.nics[0].mode = "bridge".into();
        def.nics[0].bridge = "vmbr0".into();
        assert!(fw_warnings(&def, &rules).is_empty());
        let noop = vec![VmFwRule {
            action: "accept".into(),
            ..Default::default()
        }];
        let warnings = fw_warnings(&def, &noop);
        assert!(
            warnings.iter().any(|w| w.contains("効果がありません")),
            "{warnings:?}"
        );
    }

    /// Full diagnostic bundle against the live host state
    /// (reads /proc, SMART, KVM probe): run manually with
    /// `cargo test diag_bundle_smoke -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn diag_bundle_smoke() {
        let bundle = build_diag_bundle(&DiagOptions {
            mask_ip_mac: true,
            log_lines: 50,
        });
        println!(
            "diag bundle {} entries={:?} bytes={}",
            bundle.filename,
            bundle.entries,
            bundle.zip_bytes.len()
        );
        let entries = crate::zip::read_zip(&bundle.zip_bytes).unwrap();
        assert_eq!(entries.len(), 9);
        let all: String = entries
            .iter()
            .map(|e| String::from_utf8_lossy(&e.data).into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(all.contains("KVM") || all.contains("判定"));
        assert!(!all.contains("BEGIN PRIVATE KEY-----\nMII"));
    }

    #[test]
    fn history_config_roundtrip() {
        let cfg = HistoryConfig {
            enabled: false,
            interval_secs: 300,
            keep_days: 30,
        };
        let pairs: HashMap<String, String> = cfg.render_pairs().into_iter().collect();
        assert_eq!(
            HistoryConfig::parse_pairs(&|k| pairs.get(k).cloned()).unwrap(),
            cfg
        );
        let bad = HistoryConfig {
            interval_secs: 5,
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }
}
