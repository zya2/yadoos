//! User accounts (v0.5.6): Web GUI username+password login with
//! roles, replacing PIN-only login once an admin account exists.
//! The console PIN remains as bootstrap (no accounts yet) and as
//! the lockout-recovery path via the console GUI account reset.
//!
//! Storage: accounts.conf in the data dir (0600), deliberately NOT
//! part of the declarative yadoos.conf, so config export/import
//! never carries password hashes. Passwords are PBKDF2-HMAC-SHA256
//! (120k iterations, 16-byte salt), compared in constant time.
//! The per-account VNC password is the one exception: RFB
//! challenge-response verification needs the DES key itself, so it
//! is stored as-is in this 0600 file (never exported, never
//! logged) - same constraint QEMU had for the old per-VM password.

use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Admin,
    Operator,
    Viewer,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Viewer => "viewer",
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Role::Admin => "管理者",
            Role::Operator => "操作者",
            Role::Viewer => "閲覧のみ",
        }
    }
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "admin" => Some(Role::Admin),
            "operator" => Some(Role::Operator),
            "viewer" => Some(Role::Viewer),
            _ => None,
        }
    }
    pub fn next(&self) -> Role {
        match self {
            Role::Admin => Role::Operator,
            Role::Operator => Role::Viewer,
            Role::Viewer => Role::Admin,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Account {
    pub name: String,
    pub role: Role,
    pub enabled: bool,
    pub salt_hex: String,
    pub hash_hex: String,
    /// RFB DES key material (4..=8 printable ASCII); "" = no VNC.
    pub vnc_password: String,
}

static CACHE: Mutex<Option<Vec<Account>>> = Mutex::new(None);

fn accounts_path() -> PathBuf {
    crate::vm::data_dir().join("accounts.conf")
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len().saturating_sub(1))
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    Vec::new()
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let d = Sha256::digest(key);
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.iter().map(|b| b ^ 0x36).collect::<Vec<_>>());
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(k.iter().map(|b| b ^ 0x5c).collect::<Vec<_>>());
    outer.update(inner_hash);
    outer.finalize().into()
}

const PBKDF2_ITER: u32 = 120_000;

pub fn pbkdf2(password: &str, salt: &[u8], iter: u32) -> [u8; 32] {
    let mut block = salt.to_vec();
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password.as_bytes(), &block);
    let mut out = u;
    for _ in 1..iter {
        u = hmac_sha256(password.as_bytes(), &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

pub fn hash_password(password: &str) -> Result<(String, String), String> {
    let salt = random_bytes(16);
    if salt.is_empty() {
        return Err("乱数生成に失敗しました".into());
    }
    Ok((hex(&salt), hex(&pbkdf2(password, &salt, PBKDF2_ITER))))
}

fn const_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn verify_password(acct: &Account, password: &str) -> bool {
    let salt = unhex(&acct.salt_hex);
    let expected = unhex(&acct.hash_hex);
    const_time_eq(&pbkdf2(password, &salt, PBKDF2_ITER), &expected)
}

fn parse_accounts(text: &str) -> Vec<Account> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('|').collect();
        if f.len() != 6 {
            continue;
        }
        let Some(role) = Role::parse(f[1]) else { continue };
        if !valid_name(f[0]) {
            continue;
        }
        out.push(Account {
            name: f[0].to_string(),
            role,
            enabled: f[2] == "1",
            salt_hex: f[3].to_string(),
            hash_hex: f[4].to_string(),
            vnc_password: f[5].to_string(),
        });
    }
    out
}

fn render_accounts(list: &[Account]) -> String {
    let mut out = String::from(
        "# YadoOS accounts - PBKDF2 hashes; NOT part of config export.\n# name|role|enabled|salt|hash|vnc_password\n",
    );
    for a in list {
        out.push_str(&format!(
            "{}|{}|{}|{}|{}|{}\n",
            a.name,
            a.role.as_str(),
            if a.enabled { 1 } else { 0 },
            a.salt_hex,
            a.hash_hex,
            a.vnc_password
        ));
    }
    out
}

pub fn list() -> Vec<Account> {
    let mut cache = CACHE.lock().unwrap();
    if let Some(list) = cache.as_ref() {
        return list.clone();
    }
    let list = std::fs::read_to_string(accounts_path())
        .map(|t| parse_accounts(&t))
        .unwrap_or_default();
    *cache = Some(list.clone());
    list
}

fn save(list: Vec<Account>) -> Result<(), String> {
    let path = accounts_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = path.with_extension("conf.tmp");
    std::fs::write(&tmp, render_accounts(&list))
        .map_err(|e| format!("accounts.conf 書き込み失敗: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &path).map_err(|e| format!("accounts.conf 置換失敗: {e}"))?;
    *CACHE.lock().unwrap() = Some(list);
    Ok(())
}

/// True once at least one enabled admin exists: PIN-only login is
/// then disabled (bootstrap/migration ends).
pub fn has_admin() -> bool {
    list()
        .iter()
        .any(|a| a.enabled && a.role == Role::Admin)
}

pub fn authenticate(name: &str, password: &str) -> Option<Account> {
    let acct = list().into_iter().find(|a| a.name == name)?;
    if !acct.enabled {
        // Still burn a verify so timing does not reveal state.
        let _ = verify_password(&acct, password);
        return None;
    }
    if verify_password(&acct, password) {
        Some(acct)
    } else {
        None
    }
}

fn guard_last_admin(list: &[Account]) -> Result<(), String> {
    if list.iter().any(|a| a.enabled && a.role == Role::Admin) {
        Ok(())
    } else {
        Err("有効な管理者が最低1人必要です（ロックアウト防止）".into())
    }
}

pub fn create(name: &str, password: &str, role: Role) -> Result<(), String> {
    if !valid_name(name) {
        return Err("ユーザー名は英数字と _-. で32文字までです".into());
    }
    if password.chars().count() < 8 {
        return Err("パスワードは8文字以上にしてください".into());
    }
    let mut list = list();
    if list.iter().any(|a| a.name == name) {
        return Err(format!("アカウント {name} は既にあります"));
    }
    let (salt_hex, hash_hex) = hash_password(password)?;
    list.push(Account {
        name: name.to_string(),
        role,
        enabled: true,
        salt_hex,
        hash_hex,
        vnc_password: String::new(),
    });
    save(list)?;
    crate::state::log_line(format!("[account] created {name} ({})", role.as_str()));
    Ok(())
}

pub fn delete(name: &str) -> Result<(), String> {
    let mut list = list();
    let before = list.len();
    list.retain(|a| a.name != name);
    if list.len() == before {
        return Err(format!("アカウント {name} がありません"));
    }
    guard_last_admin(&list)?;
    save(list)?;
    crate::state::log_line(format!("[account] deleted {name}"));
    Ok(())
}

pub fn set_enabled(name: &str, enabled: bool) -> Result<(), String> {
    let mut list = list();
    let acct = list
        .iter_mut()
        .find(|a| a.name == name)
        .ok_or_else(|| format!("アカウント {name} がありません"))?;
    acct.enabled = enabled;
    guard_last_admin(&list)?;
    save(list)?;
    crate::state::log_line(format!(
        "[account] {name} {}",
        if enabled { "enabled" } else { "disabled" }
    ));
    Ok(())
}

pub fn set_role(name: &str, role: Role) -> Result<(), String> {
    let mut list = list();
    let acct = list
        .iter_mut()
        .find(|a| a.name == name)
        .ok_or_else(|| format!("アカウント {name} がありません"))?;
    acct.role = role;
    guard_last_admin(&list)?;
    save(list)?;
    crate::state::log_line(format!("[account] {name} role -> {}", role.as_str()));
    Ok(())
}

pub fn set_password(name: &str, password: &str) -> Result<(), String> {
    if password.chars().count() < 8 {
        return Err("パスワードは8文字以上にしてください".into());
    }
    let (salt_hex, hash_hex) = hash_password(password)?;
    let mut list = list();
    let acct = list
        .iter_mut()
        .find(|a| a.name == name)
        .ok_or_else(|| format!("アカウント {name} がありません"))?;
    acct.salt_hex = salt_hex;
    acct.hash_hex = hash_hex;
    save(list)?;
    crate::state::log_line(format!("[account] {name} password changed"));
    Ok(())
}

pub fn set_vnc_password(name: &str, pw: &str) -> Result<(), String> {
    if !pw.is_empty() && !crate::vm::valid_vnc_password(pw) {
        return Err("VNCパスワードは4〜8文字の印字可能ASCIIです".into());
    }
    let mut list = list();
    let acct = list
        .iter_mut()
        .find(|a| a.name == name)
        .ok_or_else(|| format!("アカウント {name} がありません"))?;
    acct.vnc_password = pw.to_string();
    save(list)?;
    crate::state::log_line(format!("[account] {name} VNC password updated"));
    Ok(())
}

/// Lockout recovery from the console GUI: remove all accounts so
/// PIN bootstrap login works again.
pub fn reset_all() -> Result<(), String> {
    save(Vec::new())?;
    crate::state::log_line("[account] all accounts reset from console GUI (PIN bootstrap restored)");
    Ok(())
}

pub fn generate_password() -> String {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
    let bytes = random_bytes(14);
    if bytes.is_empty() {
        return String::new();
    }
    bytes
        .iter()
        .map(|b| CHARS[(*b as usize) % CHARS.len()] as char)
        .collect()
}

pub fn accounts_file_exists(path: &Path) -> bool {
    path.exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_known_vector() {
        // RFC 7914 PBKDF2-HMAC-SHA256, c=1, dkLen 32 (first block).
        let out = pbkdf2("password", b"salt", 1);
        assert_eq!(
            hex(&out),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }

    #[test]
    fn parse_render_roundtrip_and_roles() {
        let text = "# c\nadmin1|admin|1|aabb|ccdd|vnc12345\nview1|viewer|0|11|22|\nbad line\n";
        let list = parse_accounts(text);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].role, Role::Admin);
        assert!(!list[1].enabled);
        let again = parse_accounts(&render_accounts(&list));
        assert_eq!(again.len(), 2);
        assert_eq!(again[0].vnc_password, "vnc12345");
        assert!(valid_name("user-1.x"));
        assert!(!valid_name("a b"));
        assert!(!valid_name(""));
    }

    #[test]
    fn hash_verify() {
        let (salt, hash) = hash_password("correct horse").unwrap();
        let acct = Account {
            name: "t".into(),
            role: Role::Admin,
            enabled: true,
            salt_hex: salt,
            hash_hex: hash,
            vnc_password: String::new(),
        };
        assert!(verify_password(&acct, "correct horse"));
        assert!(!verify_password(&acct, "wrong horse"));
    }
}
