//! Host settings, stored in the [host] section of the declarative
//! config file (/data/yadoos.conf, see vm::config). The whole file
//! (host + VMs + templates) is the export/import unit: one text file
//! describes the entire inn, so a host can be rebuilt from it.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// One host bridge (vmbr0-style, v0.4.0). `uplink` is the physical
/// NIC enslaved to it ("" = internal-only bridge for guests).
/// The host IP lives on the bridge, not the uplink.
#[derive(Clone, Debug, PartialEq)]
pub struct BridgeDef {
    pub name: String,      // e.g. "vmbr0"
    pub uplink: String,    // physical NIC name or ""
    pub ip_mode: String,   // "dhcp" | "static" | "none"
    pub ip: String,        // static IPv4 (ip_mode=static)
    pub mask: String,      // static netmask
    pub gateway: String,   // static default gateway ("" = none)
    pub dns: String,       // static DNS server ("" = none)
    pub dhcp_server: bool, // serve DHCP to bridged guests (internal bridges)
}

impl BridgeDef {
    pub fn new(name: &str) -> BridgeDef {
        BridgeDef {
            name: name.to_string(),
            uplink: String::new(),
            ip_mode: "dhcp".into(),
            ip: String::new(),
            mask: "255.255.255.0".into(),
            gateway: String::new(),
            dns: String::new(),
            dhcp_server: false,
        }
    }
}

/// Role of one physical NIC, keyed by MAC so it survives
/// interface renames/reboots (v0.6.0). Attack-surface separation:
/// management services (Web GUI / API / metrics / external VNC /
/// WoL) bind only on mgmt/both NICs and are firewall-dropped on
/// vm/unused NICs and guest bridges/taps.
#[derive(Clone, Debug, PartialEq)]
pub struct NicRoleDef {
    pub mac: String,  // lowercase aa:bb:cc:dd:ee:ff
    pub role: String, // "mgmt" | "vm" | "both" | "unused"
}

impl NicRoleDef {
    pub fn is_mgmt(&self) -> bool {
        matches!(self.role.as_str(), "mgmt" | "both")
    }
    pub fn is_vm(&self) -> bool {
        matches!(self.role.as_str(), "vm" | "both")
    }
}

pub fn role_label(role: &str) -> &'static str {
    match role {
        "mgmt" => "管理用",
        "vm" => "VMネットワーク用",
        "unused" => "未使用",
        _ => "兼用",
    }
}

pub fn valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub hostname: String,
    pub web_port: u16,           // HTTP (redirects to HTTPS)
    pub https_port: u16,         // Web GUI
    pub governor: String,        // "" = leave as-is | cpufreq governor name
    pub bridges: Vec<BridgeDef>, // host bridges, applied at boot
    // Backup + alerts (v0.5.0).
    pub backup_keep: u32,        // retention: keep newest N per VM (0 = unlimited)
    pub backup_schedule: String, // "" = off | "HH:MM" daily (JST) all-VM backup
    pub alert_disk_pct: u32,     // data partition usage alert threshold %
    pub alert_temp_c: u32,       // hwmon temperature alert threshold °C
    pub nic_roles: Vec<NicRoleDef>, // per-NIC role by MAC (v0.6.0); absent = both
    // Operations set (v0.12.0, ops2): notifications, external
    // backup copy, resource history, setup checklist state.
    pub notify: crate::ops2::NotifyConfig,
    pub ext_backup: crate::ops2::ExtBackupConfig,
    pub history: crate::ops2::HistoryConfig,
    pub setup_ack_kvm_tcg: bool, // operator acknowledged TCG fallback
    // Storage pools / peers / replication (v0.13.0).
    pub pools: Vec<crate::pool::PoolDef>,
    pub peers: Vec<crate::migrate::PeerDef>,
    pub replicas: Vec<crate::migrate::ReplicaDef>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            hostname: crate::brand::HOSTNAME.to_string(),
            web_port: 8080,
            https_port: 8443,
            governor: String::new(),
            bridges: Vec::new(),
            backup_keep: 3,
            backup_schedule: String::new(),
            alert_disk_pct: 90,
            alert_temp_c: 80,
            nic_roles: Vec::new(),
            notify: crate::ops2::NotifyConfig::default(),
            ext_backup: crate::ops2::ExtBackupConfig::default(),
            history: crate::ops2::HistoryConfig::default(),
            setup_ack_kvm_tcg: false,
            pools: Vec::new(),
            peers: Vec::new(),
            replicas: Vec::new(),
        }
    }
}

static CURRENT: Mutex<Option<(Settings, PathBuf)>> = Mutex::new(None);

/// Load host settings from the config file (parsed by vm::config so
/// the file is read once, as one declarative document).
pub fn load(data_dir: &Path) -> Settings {
    let cfg = crate::vm::load_config(data_dir);
    let s = cfg.host.clone();
    *CURRENT.lock().unwrap() = Some((s.clone(), data_dir.to_path_buf()));
    s
}

pub fn data_dir() -> PathBuf {
    CURRENT
        .lock()
        .unwrap()
        .as_ref()
        .map(|(_, d)| d.clone())
        .unwrap_or_else(|| PathBuf::from("/data"))
}

pub fn get() -> Settings {
    CURRENT
        .lock()
        .unwrap()
        .as_ref()
        .map(|(s, _)| s.clone())
        .unwrap_or_default()
}

/// Update host settings and persist the whole declarative config.
pub fn update(s: Settings) -> Result<(), String> {
    validate(&s)?;
    let dir = data_dir();
    crate::vm::update_host_settings(&dir, s.clone())?;
    *CURRENT.lock().unwrap() = Some((s, dir));
    Ok(())
}

/// Adopt imported host settings into the live CURRENT copy
/// (config import path; persistence already happened in vm).
pub fn adopt(s: Settings) {
    let dir = data_dir();
    *CURRENT.lock().unwrap() = Some((s, dir));
}

pub fn valid_hhmm(t: &str) -> bool {
    let Some((h, m)) = t.split_once(':') else {
        return false;
    };
    h.len() == 2
        && m.len() == 2
        && matches!(h.parse::<u32>(), Ok(0..=23))
        && matches!(m.parse::<u32>(), Ok(0..=59))
}

pub fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 63
        && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !h.starts_with('-')
        && !h.ends_with('-')
}

pub fn validate(s: &Settings) -> Result<(), String> {
    if !valid_hostname(&s.hostname) {
        return Err("ホスト名は英数字とハイフンのみ、63文字以内にしてください".into());
    }
    if s.web_port == 0 || s.https_port == 0 {
        return Err("ポート番号が不正です".into());
    }
    if !s.governor.is_empty()
        && !matches!(
            s.governor.as_str(),
            "performance" | "powersave" | "ondemand" | "schedutil" | "conservative"
        )
    {
        return Err(format!("CPUガバナが不正です: {}", s.governor));
    }
    if s.web_port == s.https_port {
        return Err("HTTPとHTTPSのポートは分けてください".into());
    }
    if s.backup_keep > 100 {
        return Err("バックアップ保持数は0〜100にしてください（0=無制限）".into());
    }
    if !s.backup_schedule.is_empty() && !valid_hhmm(&s.backup_schedule) {
        return Err("バックアップスケジュールは HH:MM 形式にしてください（空欄で無効）".into());
    }
    if !(50..=100).contains(&s.alert_disk_pct) {
        return Err("容量アラート閾値は50〜100%にしてください".into());
    }
    if !(40..=120).contains(&s.alert_temp_c) {
        return Err("温度アラート閾値は40〜120℃にしてください".into());
    }
    s.notify.validate()?;
    s.ext_backup.validate()?;
    s.history.validate()?;
    if s.nic_roles.len() > 32 {
        return Err("NIC役割は32件までです".into());
    }
    for (i, r) in s.nic_roles.iter().enumerate() {
        if !valid_mac(&r.mac) {
            return Err(format!("NIC役割のMACアドレスが不正です: {}", r.mac));
        }
        if !matches!(r.role.as_str(), "mgmt" | "vm" | "both" | "unused") {
            return Err(format!("NIC役割が不正です: {}", r.role));
        }
        if s.nic_roles[..i]
            .iter()
            .any(|o| o.mac.eq_ignore_ascii_case(&r.mac))
        {
            return Err(format!("NIC役割のMAC {} が重複しています", r.mac));
        }
    }
    if s.bridges.len() > 8 {
        return Err("ブリッジは8個までです".into());
    }
    for (i, b) in s.bridges.iter().enumerate() {
        if !crate::vm::valid_iface_name(&b.name)
            || b.name.starts_with("tap")
            || b.name.starts_with("yv")
        {
            return Err(format!(
                "ブリッジ名が不正です: {}（15文字以内、tap*/yv* は予約名）",
                b.name
            ));
        }
        // A DHCP server on a bridge with a physical uplink would
        // race the LAN's real DHCP server and hand out wrong
        // leases to the whole network. Internal bridges only.
        if b.dhcp_server && !b.uplink.is_empty() {
            return Err(format!(
                "ブリッジ {} は物理NIC（{}）に接続されているためDHCPサーバーを有効にできません（LANのDHCPと競合します。アップリンクなしの内部ブリッジでのみ使えます）",
                b.name, b.uplink
            ));
        }
        if b.dhcp_server && b.ip_mode != "static" {
            return Err(format!(
                "ブリッジ {} のDHCPサーバーには静的IPが必要です",
                b.name
            ));
        }
        // IP-ish fields are rendered into the config encoding
        // (';'/'|' separated): separators are injection.
        for (label, v) in [
            ("IPアドレス", &b.ip),
            ("ネットマスク", &b.mask),
            ("ゲートウェイ", &b.gateway),
            ("DNS", &b.dns),
        ] {
            if !v.is_empty() && v.parse::<std::net::Ipv4Addr>().is_err() {
                return Err(format!("ブリッジ{}の{label}が不正です: {v}", b.name));
            }
        }
        if b.ip_mode == "static" {
            if let (Ok(ip), Ok(mask)) = (
                b.ip.parse::<std::net::Ipv4Addr>(),
                b.mask.parse::<std::net::Ipv4Addr>(),
            ) {
                let (ip, mask) = (u32::from(ip), u32::from(mask));
                // Contiguous mask, host part neither network nor
                // broadcast address.
                let inv = !mask;
                if inv & inv.wrapping_add(1) != 0 {
                    return Err(format!(
                        "ブリッジ{}のネットマスクが不正です: {}",
                        b.name, b.mask
                    ));
                }
                if ip & inv == 0 || ip & inv == inv {
                    return Err(format!(
                        "ブリッジ{}のIPアドレスがネットワーク/ブロードキャストアドレスです: {}",
                        b.name, b.ip
                    ));
                }
            }
        }
        if s.bridges[..i].iter().any(|o| o.name == b.name) {
            return Err(format!("ブリッジ {} が重複しています", b.name));
        }
        if !b.uplink.is_empty()
            && (!crate::vm::valid_iface_name(&b.uplink)
                || b.uplink.starts_with("tap")
                || b.uplink.starts_with("yv")
                || s.bridges.iter().any(|o| o.name == b.uplink))
        {
            return Err(format!("アップリンクNIC名が不正です: {}", b.uplink));
        }
        if b.uplink == b.name {
            return Err("ブリッジ自身をアップリンクにはできません".into());
        }
        if s.bridges[..i]
            .iter()
            .any(|o| !o.uplink.is_empty() && o.uplink == b.uplink)
            && !b.uplink.is_empty()
        {
            return Err(format!("NIC {} は他のブリッジのアップリンクです", b.uplink));
        }
        if !matches!(b.ip_mode.as_str(), "dhcp" | "static" | "none") {
            return Err("ブリッジIPモードは dhcp/static/none のどれかです".into());
        }
        if b.ip_mode == "static" {
            for (label, v) in [("IPアドレス", &b.ip), ("ネットマスク", &b.mask)] {
                if v.parse::<std::net::Ipv4Addr>().is_err() {
                    return Err(format!("ブリッジ{}の{label}が不正です: {v}", b.name));
                }
            }
            for (label, v) in [("ゲートウェイ", &b.gateway), ("DNS", &b.dns)] {
                if !v.is_empty() && v.parse::<std::net::Ipv4Addr>().is_err() {
                    return Err(format!("ブリッジ{}の{label}が不正です: {v}", b.name));
                }
            }
        }
    }
    // Storage pools / peers / replicas (v0.13.0).
    if s.pools.len() > 32 {
        return Err("ストレージプールは32件までです".into());
    }
    for (i, pool) in s.pools.iter().enumerate() {
        if !crate::pool::valid_pool_id(&pool.id) {
            return Err(format!("プールIDが不正です: {}", pool.id));
        }
        if !crate::pool::valid_pool_kind(&pool.kind) {
            return Err(format!("プール種別が不正です: {}", pool.kind));
        }
        if s.pools[..i].iter().any(|o| o.id == pool.id) {
            return Err(format!("プール {} が重複しています", pool.id));
        }
    }
    if s.peers.len() > 32 {
        return Err("ピアホストは32件までです".into());
    }
    for (i, peer) in s.peers.iter().enumerate() {
        // Token may be empty after config import (stripped);
        // peer operations refuse then with guidance.
        if !peer.token.is_empty() {
            crate::migrate::validate_peer(peer)?;
        } else if !crate::migrate::valid_peer_id(&peer.id)
            || !crate::migrate::valid_peer_address(&peer.address)
        {
            return Err(format!("ピア {} の定義が不正です", peer.id));
        }
        if s.peers[..i].iter().any(|o| o.id == peer.id) {
            return Err(format!("ピア {} が重複しています", peer.id));
        }
    }
    for replica in &s.replicas {
        if !(100..=999).contains(&replica.vm_id) {
            return Err(format!("複製対象VM IDが不正です: {}", replica.vm_id));
        }
        if !s.peers.iter().any(|p| p.id == replica.peer_id) {
            return Err(format!(
                "複製先ピア {} が登録されていません",
                replica.peer_id
            ));
        }
        if replica.interval_hours > 8760 {
            return Err("複製間隔は8760時間以内にしてください".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_validation_hardening() {
        let base = Settings::default();
        let bridge = |uplink: &str, dhcp: bool, ip: &str, mask: &str| {
            let mut s = base.clone();
            s.bridges = vec![BridgeDef {
                name: "vmbr1".into(),
                uplink: uplink.into(),
                ip_mode: "static".into(),
                ip: ip.into(),
                mask: mask.into(),
                gateway: String::new(),
                dns: String::new(),
                dhcp_server: dhcp,
            }];
            s
        };
        // DHCP server on a physical uplink is refused.
        assert!(validate(&bridge("eth0", true, "192.168.99.1", "255.255.255.0")).is_err());
        assert!(validate(&bridge("", true, "192.168.99.1", "255.255.255.0")).is_ok());
        // Separator injection / bad mask / network address.
        assert!(validate(&bridge("", false, "192.168.99.1,evil", "255.255.255.0")).is_err());
        assert!(validate(&bridge("", false, "192.168.99.1", "255.0.255.0")).is_err());
        assert!(validate(&bridge("", false, "192.168.99.0", "255.255.255.0")).is_err());
        assert!(validate(&bridge("", false, "192.168.99.255", "255.255.255.0")).is_err());
        // Governor whitelist.
        let mut s = base.clone();
        s.governor = "performance; rm".into();
        assert!(validate(&s).is_err());
    }

    #[test]
    fn nic_role_validation() {
        let mut s = Settings::default();
        s.nic_roles = vec![NicRoleDef {
            mac: "aa:bb:cc:dd:ee:ff".into(),
            role: "mgmt".into(),
        }];
        assert!(validate(&s).is_ok());
        s.nic_roles[0].role = "root".into();
        assert!(validate(&s).is_err());
        s.nic_roles[0].role = "vm".into();
        s.nic_roles[0].mac = "not-a-mac".into();
        assert!(validate(&s).is_err());
        s.nic_roles = vec![
            NicRoleDef { mac: "aa:bb:cc:dd:ee:ff".into(), role: "mgmt".into() },
            NicRoleDef { mac: "AA:BB:CC:DD:EE:FF".into(), role: "vm".into() },
        ];
        assert!(validate(&s).is_err());
    }

    #[test]
    fn hostname_rules() {
        assert!(valid_hostname("yadoos"));
        assert!(valid_hostname("r320-1"));
        assert!(!valid_hostname("-bad"));
        assert!(!valid_hostname("bad_name"));
        assert!(!valid_hostname(""));
    }
}
